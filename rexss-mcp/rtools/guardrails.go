package rtools

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Config holds runtime guardrails for outbound HTTP requests made by MCP tools.
type Config struct {
	Timeout          time.Duration
	MaxBodyBytes     int64
	MaxRedirects     int
	AllowPrivateIPs  bool
	AllowActiveProbe bool
	AllowedHosts     []string
	RateLimitRPS     float64
	CacheTTL         time.Duration
	UserAgent        string
}

// LoadConfigFromEnv builds a guardrail Config from environment variables with safe defaults.
func LoadConfigFromEnv() Config {
	cfg := Config{
		Timeout:          10 * time.Second,
		MaxBodyBytes:     2 * 1024 * 1024, // 2 MiB
		MaxRedirects:     5,
		AllowPrivateIPs:  parseBoolEnv("REXSS_ALLOW_PRIVATE_IPS", false),
		AllowActiveProbe: parseBoolEnv("REXSS_ALLOW_ACTIVE_PROBE", false),
		RateLimitRPS:     2.0,
		CacheTTL:         60 * time.Second,
		UserAgent:        "rexss-scanner/2.0 (defensive-security-audit)",
	}

	if v := os.Getenv("REXSS_HTTP_TIMEOUT_SECONDS"); v != "" {
		if sec, err := strconv.Atoi(v); err == nil && sec > 0 && sec <= 60 {
			cfg.Timeout = time.Duration(sec) * time.Second
		}
	}
	if v := os.Getenv("REXSS_MAX_BODY_BYTES"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 1024 && n <= 10*1024*1024 {
			cfg.MaxBodyBytes = n
		}
	}
	if v := os.Getenv("REXSS_MAX_REDIRECTS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 10 {
			cfg.MaxRedirects = n
		}
	}
	if v := os.Getenv("REXSS_RATE_LIMIT_RPS"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 && f <= 50 {
			cfg.RateLimitRPS = f
		}
	}
	if v := os.Getenv("REXSS_ALLOWED_HOSTS"); v != "" {
		for _, h := range strings.Split(v, ",") {
			trimmed := strings.ToLower(strings.TrimSpace(h))
			if trimmed != "" {
				cfg.AllowedHosts = append(cfg.AllowedHosts, trimmed)
			}
		}
	}
	return cfg
}

func parseBoolEnv(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

var (
	// Carrier-grade NAT (RFC 6598) and cloud metadata / special ranges.
	_, cgnatNet, _ = net.ParseCIDR("100.64.0.0/10")
	metadataIP     = net.ParseIP("169.254.169.254")
)

// isBlockedIP returns true for loopback, private, link-local, multicast, CGNAT, or unspecified IPs.
func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		if ip4.Equal(metadataIP) || (cgnatNet != nil && cgnatNet.Contains(ip4)) {
			return true
		}
	}
	return false
}

// ValidateTargetURL checks scheme, credentials, host syntax, and (when private IPs are blocked)
// resolves DNS to reject SSRF targets.
func ValidateTargetURL(rawURL string, cfg Config) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("blocked url scheme %q: only http and https are allowed", u.Scheme)
	}
	if u.User != nil {
		return nil, errors.New("blocked url: embedded userinfo credentials are not permitted")
	}
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("invalid url: missing hostname")
	}
	if cfg.AllowPrivateIPs {
		return u, nil
	}

	lowerHost := strings.ToLower(host)
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") || strings.HasSuffix(lowerHost, ".internal") {
		return nil, fmt.Errorf("blocked host %q (SSRF guardrail)", host)
	}

	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip) {
			return nil, fmt.Errorf("blocked ip address %s (SSRF guardrail)", ip.String())
		}
		return u, nil
	}

	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, fmt.Errorf("dns resolution failed for %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no ip addresses resolved for %q", host)
	}
	for _, ip := range ips {
		if isBlockedIP(ip) {
			return nil, fmt.Errorf("blocked resolved ip %s for host %q (SSRF guardrail)", ip.String(), host)
		}
	}
	return u, nil
}

// IsProbeAllowed checks whether active canary probing is permitted for the given URL.
// Probing requires either an explicit host allowlist match or REXSS_ALLOW_ACTIVE_PROBE=true.
func IsProbeAllowed(u *url.URL, cfg Config) bool {
	if u == nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if len(cfg.AllowedHosts) > 0 {
		for _, allowed := range cfg.AllowedHosts {
			if allowed == host {
				return true
			}
			if strings.HasPrefix(allowed, "*.") {
				suffix := strings.TrimPrefix(allowed, "*")
				if strings.HasSuffix(host, suffix) && host != strings.TrimPrefix(suffix, ".") {
					return true
				}
			}
		}
		return false
	}
	return cfg.AllowActiveProbe
}

// FetchResponse holds a sanitized, bounded HTTP response snapshot.
type FetchResponse struct {
	URL         string              `json:"url"`
	FinalURL    string              `json:"final_url"`
	StatusCode  int                 `json:"status_code"`
	ContentType string              `json:"content_type"`
	Headers     map[string][]string `json:"headers"`
	Body        string              `json:"body"`
	Truncated   bool                `json:"truncated"`
	Cached      bool                `json:"cached"`
	FetchedAt   time.Time           `json:"fetched_at"`
}

type cacheEntry struct {
	resp      FetchResponse
	expiresAt time.Time
}

// SafeClient enforces SSRF protection, timeouts, redirect limits, body caps,
// per-host rate limiting, and URL response deduplication caching.
type SafeClient struct {
	cfg        Config
	httpClient *http.Client

	mu       sync.Mutex
	cache    map[string]cacheEntry
	lastCall map[string]time.Time
}

// NewSafeClient constructs a hardened SafeClient using the supplied Config.
func NewSafeClient(cfg Config) *SafeClient {
	dialer := &net.Dialer{
		Timeout:   cfg.Timeout,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		Proxy:               nil, // Do not honor ambient proxy env vars for SSRF safety.
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        20,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if cfg.AllowPrivateIPs {
				return dialer.DialContext(ctx, network, addr)
			}
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if ip := net.ParseIP(host); ip != nil {
				if isBlockedIP(ip) {
					return nil, fmt.Errorf("blocked dial target ip %s (SSRF guardrail)", ip.String())
				}
				return dialer.DialContext(ctx, network, addr)
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ipAddr := range ips {
				if !isBlockedIP(ipAddr.IP) {
					return dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				}
			}
			return nil, fmt.Errorf("all resolved ips for %q are blocked (SSRF guardrail)", host)
		},
	}

	client := &http.Client{
		Timeout:   cfg.Timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= cfg.MaxRedirects {
				return fmt.Errorf("exceeded max redirects (%d)", cfg.MaxRedirects)
			}
			if _, err := ValidateTargetURL(req.URL.String(), cfg); err != nil {
				return fmt.Errorf("redirect blocked: %w", err)
			}
			return nil
		},
	}

	return &SafeClient{
		cfg:        cfg,
		httpClient: client,
		cache:      make(map[string]cacheEntry),
		lastCall:   make(map[string]time.Time),
	}
}

func (c *SafeClient) Config() Config {
	return c.cfg
}

func (c *SafeClient) waitRateLimit(ctx context.Context, host string) error {
	if c.cfg.RateLimitRPS <= 0 {
		return nil
	}
	minInterval := time.Duration(float64(time.Second) / c.cfg.RateLimitRPS)

	c.mu.Lock()
	last := c.lastCall[host]
	now := time.Now()
	wait := minInterval - now.Sub(last)
	if wait <= 0 {
		c.lastCall[host] = now
		c.mu.Unlock()
		return nil
	}
	c.lastCall[host] = now.Add(wait)
	c.mu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Get fetches a URL safely, using the in-memory TTL cache unless useCache is false.
func (c *SafeClient) Get(ctx context.Context, rawURL string, useCache bool) (FetchResponse, error) {
	u, err := ValidateTargetURL(rawURL, c.cfg)
	if err != nil {
		return FetchResponse{}, err
	}
	canonical := u.String()

	if useCache && c.cfg.CacheTTL > 0 {
		c.mu.Lock()
		entry, ok := c.cache[canonical]
		c.mu.Unlock()
		if ok && time.Now().Before(entry.expiresAt) {
			cached := entry.resp
			cached.Cached = true
			return cached, nil
		}
	}

	if err := c.waitRateLimit(ctx, strings.ToLower(u.Hostname())); err != nil {
		return FetchResponse{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, canonical, nil)
	if err != nil {
		return FetchResponse{}, err
	}
	req.Header.Set("User-Agent", c.cfg.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/javascript,text/plain;q=0.9,*/*;q=0.8")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return FetchResponse{}, err
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, c.cfg.MaxBodyBytes+1)
	rawBody, err := io.ReadAll(limited)
	if err != nil {
		return FetchResponse{}, fmt.Errorf("failed reading response body: %w", err)
	}
	truncated := int64(len(rawBody)) > c.cfg.MaxBodyBytes
	if truncated {
		rawBody = rawBody[:c.cfg.MaxBodyBytes]
	}

	headers := make(map[string][]string, len(resp.Header))
	for k, vals := range resp.Header {
		if strings.EqualFold(k, "Set-Cookie") {
			// Redact cookie values while preserving attribute flags for security inspection.
			redacted := make([]string, 0, len(vals))
			for _, cookie := range vals {
				redacted = append(redacted, redactSetCookieValue(cookie))
			}
			headers[k] = redacted
			continue
		}
		cp := make([]string, len(vals))
		copy(cp, vals)
		headers[k] = cp
	}

	finalURL := canonical
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	result := FetchResponse{
		URL:         canonical,
		FinalURL:    finalURL,
		StatusCode:  resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Headers:     headers,
		Body:        string(rawBody),
		Truncated:   truncated,
		Cached:      false,
		FetchedAt:   time.Now().UTC(),
	}

	if useCache && c.cfg.CacheTTL > 0 && resp.StatusCode >= 200 && resp.StatusCode < 400 {
		c.mu.Lock()
		c.cache[canonical] = cacheEntry{
			resp:      result,
			expiresAt: time.Now().Add(c.cfg.CacheTTL),
		}
		c.mu.Unlock()
	}

	return result, nil
}

func redactSetCookieValue(header string) string {
	parts := strings.Split(header, ";")
	if len(parts) == 0 {
		return ""
	}
	nameVal := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
	first := nameVal[0] + "=<redacted>"
	out := make([]string, 0, len(parts))
	out = append(out, first)
	for _, p := range parts[1:] {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return strings.Join(out, "; ")
}

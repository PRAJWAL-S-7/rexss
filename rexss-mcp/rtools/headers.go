package rtools

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type InspectHeadersInput struct {
	URL string `json:"url"`
}

type CSPAnalysis struct {
	Present          bool     `json:"present"`
	Raw              string   `json:"raw,omitempty"`
	BlocksInline     bool     `json:"blocks_inline"`
	HasUnsafeInline  bool     `json:"has_unsafe_inline"`
	HasUnsafeEval    bool     `json:"has_unsafe_eval"`
	HasWildcardSrc   bool     `json:"has_wildcard_script_src"`
	HasNonceOrHash   bool     `json:"has_nonce_or_hash"`
	MissingObjectSrc bool     `json:"missing_object_src"`
	StrengthScore    int      `json:"strength_score"`
	Weaknesses       []string `json:"weaknesses"`
}

type CookieFlagSummary struct {
	Name     string `json:"name"`
	HttpOnly bool   `json:"http_only"`
	Secure   bool   `json:"secure"`
	SameSite string `json:"same_site"`
}

type HeaderReport struct {
	URL                 string              `json:"url"`
	FinalURL            string              `json:"final_url"`
	StatusCode          int                 `json:"status_code"`
	ContentType         string              `json:"content_type"`
	XContentTypeOptions string              `json:"x_content_type_options"`
	XFrameOptions       string              `json:"x_frame_options"`
	ReferrerPolicy      string              `json:"referrer_policy"`
	HSTS                string              `json:"strict_transport_security"`
	CSP                 CSPAnalysis         `json:"csp_analysis"`
	Cookies             []CookieFlagSummary `json:"cookies"`
	Cached              bool                `json:"cached"`
}

func firstHeader(h map[string][]string, name string) string {
	for k, vals := range h {
		if strings.EqualFold(k, name) && len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func allHeaders(h map[string][]string, name string) []string {
	for k, vals := range h {
		if strings.EqualFold(k, name) {
			return vals
		}
	}
	return nil
}

// AnalyzeCSP deterministically evaluates a Content-Security-Policy header for XSS mitigation strength.
func AnalyzeCSP(csp string) CSPAnalysis {
	trimmed := strings.TrimSpace(csp)
	if trimmed == "" {
		return CSPAnalysis{
			Present:          false,
			BlocksInline:     false,
			MissingObjectSrc: true,
			StrengthScore:    0,
			Weaknesses:       []string{"missing_csp"},
		}
	}

	directives := make(map[string]string)
	for _, part := range strings.Split(trimmed, ";") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		fields := strings.Fields(p)
		if len(fields) == 0 {
			continue
		}
		key := strings.ToLower(fields[0])
		val := strings.ToLower(strings.Join(fields[1:], " "))
		directives[key] = val
	}

	scriptSrc, hasScript := directives["script-src"]
	if !hasScript {
		scriptSrc = directives["default-src"]
	}

	analysis := CSPAnalysis{
		Present:       true,
		Raw:           trimmed,
		StrengthScore: 70,
		Weaknesses:    []string{},
	}

	if scriptSrc == "" {
		analysis.Weaknesses = append(analysis.Weaknesses, "missing_script_and_default_src")
		analysis.StrengthScore -= 40
	} else {
		hasNonceOrHash := strings.Contains(scriptSrc, "'nonce-") ||
			strings.Contains(scriptSrc, "'sha256-") ||
			strings.Contains(scriptSrc, "'sha384-") ||
			strings.Contains(scriptSrc, "'sha512-")
		analysis.HasNonceOrHash = hasNonceOrHash

		hasUnsafeInline := strings.Contains(scriptSrc, "'unsafe-inline'")
		analysis.HasUnsafeInline = hasUnsafeInline
		if hasUnsafeInline && !hasNonceOrHash {
			analysis.Weaknesses = append(analysis.Weaknesses, "unsafe_inline")
			analysis.StrengthScore -= 35
		} else if !hasUnsafeInline || hasNonceOrHash {
			analysis.BlocksInline = true
			analysis.StrengthScore += 15
		}

		if strings.Contains(scriptSrc, "'unsafe-eval'") {
			analysis.HasUnsafeEval = true
			analysis.Weaknesses = append(analysis.Weaknesses, "unsafe_eval")
			analysis.StrengthScore -= 20
		}

		for _, tok := range strings.Fields(scriptSrc) {
			if tok == "*" || tok == "https:" || tok == "http:" || tok == "data:" {
				analysis.HasWildcardSrc = true
				analysis.Weaknesses = append(analysis.Weaknesses, "wildcard_or_scheme_script_src")
				analysis.StrengthScore -= 25
				break
			}
		}
	}

	if _, ok := directives["object-src"]; !ok {
		analysis.MissingObjectSrc = true
		analysis.Weaknesses = append(analysis.Weaknesses, "missing_object_src")
		analysis.StrengthScore -= 10
	}

	if _, ok := directives["base-uri"]; ok {
		analysis.StrengthScore += 5
	}
	if analysis.HasNonceOrHash {
		analysis.StrengthScore += 10
	}

	if analysis.StrengthScore < 0 {
		analysis.StrengthScore = 0
	}
	if analysis.StrengthScore > 100 {
		analysis.StrengthScore = 100
	}
	return analysis
}

func summarizeCookies(setCookies []string) []CookieFlagSummary {
	out := make([]CookieFlagSummary, 0, len(setCookies))
	for _, sc := range setCookies {
		parts := strings.Split(sc, ";")
		if len(parts) == 0 {
			continue
		}
		nameVal := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
		summary := CookieFlagSummary{
			Name:     nameVal[0],
			SameSite: "unspecified",
		}
		for _, attr := range parts[1:] {
			a := strings.TrimSpace(attr)
			lower := strings.ToLower(a)
			switch {
			case lower == "httponly":
				summary.HttpOnly = true
			case lower == "secure":
				summary.Secure = true
			case strings.HasPrefix(lower, "samesite="):
				summary.SameSite = strings.TrimPrefix(lower, "samesite=")
			}
		}
		out = append(out, summary)
	}
	return out
}

// NewInspectHeadersHandler returns an MCP tool handler that inspects HTTP security headers.
func NewInspectHeadersHandler(client *SafeClient) mcp.ToolHandlerFor[InspectHeadersInput, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, input InspectHeadersInput) (*mcp.CallToolResult, any, error) {
		resp, err := client.Get(ctx, input.URL, true)
		if err != nil {
			return errorToolResult(fmt.Sprintf("inspect_headers failed: %s", err.Error())), nil, nil
		}

		report := HeaderReport{
			URL:                 resp.URL,
			FinalURL:            resp.FinalURL,
			StatusCode:          resp.StatusCode,
			ContentType:         resp.ContentType,
			XContentTypeOptions: firstHeader(resp.Headers, "X-Content-Type-Options"),
			XFrameOptions:       firstHeader(resp.Headers, "X-Frame-Options"),
			ReferrerPolicy:      firstHeader(resp.Headers, "Referrer-Policy"),
			HSTS:                firstHeader(resp.Headers, "Strict-Transport-Security"),
			CSP:                 AnalyzeCSP(firstHeader(resp.Headers, "Content-Security-Policy")),
			Cookies:             summarizeCookies(allHeaders(resp.Headers, "Set-Cookie")),
			Cached:              resp.Cached,
		}
		return jsonToolResult(report), nil, nil
	}
}

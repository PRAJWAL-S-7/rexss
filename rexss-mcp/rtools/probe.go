package rtools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type ProbeReflectionInput struct {
	URL   string `json:"url"`
	Param string `json:"param"`
}

type ProbeReflectionResult struct {
	URL                   string   `json:"url"`
	Param                 string   `json:"param"`
	ProbeToken            string   `json:"probe_token"`
	StatusCode            int      `json:"status_code"`
	ContentType           string   `json:"content_type"`
	Reflected             bool     `json:"reflected"`
	Context               string   `json:"context"`
	UnescapedChars        []string `json:"unescaped_chars"`
	HTMLSpecialEscaped    bool     `json:"html_special_escaped"`
	CSPPresent            bool     `json:"csp_present"`
	CSPBlocksInline       bool     `json:"csp_blocks_inline"`
	CSPStrengthScore      int      `json:"csp_strength_score"`
	ExecutableContextRisk string   `json:"executable_context_risk"` // high | medium | low | none
	EvidenceSnippet       string   `json:"evidence_snippet"`
	ProbeAllowed          bool     `json:"probe_allowed"`
}

func randomCanaryPrefix() string {
	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		return "rexssprobe"
	}
	return "rexss" + hex.EncodeToString(buf)
}

var (
	scriptBlockRe = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>`)
	commentRe     = regexp.MustCompile(`(?s)<!--.*?-->`)
)

// ClassifyReflectionContext deterministically identifies where a benign marker appears in HTML.
func ClassifyReflectionContext(body string, marker string, contentType string) string {
	idx := strings.Index(body, marker)
	if idx < 0 {
		return "none"
	}
	ctLower := strings.ToLower(contentType)
	if strings.Contains(ctLower, "application/json") || strings.Contains(ctLower, "text/plain") {
		return "non_html_response"
	}

	// Check HTML comments first.
	for _, loc := range commentRe.FindAllStringIndex(body, -1) {
		if idx >= loc[0] && idx < loc[1] {
			return "html_comment"
		}
	}

	// Check <script> blocks.
	for _, loc := range scriptBlockRe.FindAllStringIndex(body, -1) {
		if idx >= loc[0] && idx < loc[1] {
			before := body[loc[0]:idx]
			if countUnescaped(before, '"')%2 == 1 {
				return "script_string_double"
			}
			if countUnescaped(before, '\'')%2 == 1 {
				return "script_string_single"
			}
			return "script_raw"
		}
	}

	// Check if inside an HTML opening tag attribute.
	lastOpen := strings.LastIndex(body[:idx], "<")
	lastClose := strings.LastIndex(body[:idx], ">")
	if lastOpen > lastClose {
		tagBefore := body[lastOpen:idx]
		lowerTag := strings.ToLower(tagBefore)
		if strings.Contains(lowerTag, "href=") || strings.Contains(lowerTag, "src=") || strings.Contains(lowerTag, "action=") {
			return "url_attribute"
		}
		if eq := strings.LastIndex(tagBefore, "="); eq >= 0 {
			afterEq := strings.TrimSpace(tagBefore[eq+1:])
			if strings.HasPrefix(afterEq, "\"") && strings.Count(afterEq, "\"") == 1 {
				return "html_attribute_double"
			}
			if strings.HasPrefix(afterEq, "'") && strings.Count(afterEq, "'") == 1 {
				return "html_attribute_single"
			}
			return "html_attribute_unquoted"
		}
		return "html_tag"
	}

	return "html_text"
}

func countUnescaped(s string, target byte) int {
	count := 0
	for i := 0; i < len(s); i++ {
		if s[i] == target {
			backslashes := 0
			for j := i - 1; j >= 0 && s[j] == '\\'; j-- {
				backslashes++
			}
			if backslashes%2 == 0 {
				count++
			}
		}
	}
	return count
}

// ComputeContextRisk scores whether the observed reflection context + encoding allows injection risk.
func ComputeContextRisk(refCtx string, unescaped []string, contentType string, csp CSPAnalysis) string {
	if refCtx == "none" || refCtx == "non_html_response" {
		return "none"
	}
	has := make(map[string]bool, len(unescaped))
	for _, ch := range unescaped {
		has[ch] = true
	}

	ctLower := strings.ToLower(contentType)
	if !strings.Contains(ctLower, "html") && !strings.Contains(ctLower, "xml") && ctLower != "" {
		return "low"
	}

	high := false
	medium := false
	switch refCtx {
	case "html_text":
		high = has["<"] && has[">"]
		medium = has["<"] || has[">"]
	case "html_attribute_double":
		high = has["\""]
		medium = has["<"] || has[">"]
	case "html_attribute_single":
		high = has["'"]
		medium = has["<"] || has[">"]
	case "html_attribute_unquoted", "html_tag":
		high = true
	case "script_string_double":
		high = has["\""] || (has["<"] && has[">"])
	case "script_string_single":
		high = has["'"] || (has["<"] && has[">"])
	case "script_raw":
		high = true
	case "url_attribute":
		medium = true
	case "html_comment":
		medium = has[">"] && has["<"]
	}

	if high {
		if csp.Present && csp.BlocksInline {
			return "medium"
		}
		return "high"
	}
	if medium {
		return "medium"
	}
	return "low"
}

func makeEvidenceSnippet(body string, marker string, window int) string {
	idx := strings.Index(body, marker)
	if idx < 0 {
		return ""
	}
	start := idx - window
	if start < 0 {
		start = 0
	}
	end := idx + len(marker) + window
	if end > len(body) {
		end = len(body)
	}
	snippet := body[start:end]
	snippet = strings.ReplaceAll(snippet, "\r", " ")
	snippet = strings.ReplaceAll(snippet, "\n", " ")
	return strings.TrimSpace(snippet)
}

// NewProbeReflectionHandler runs a safe, benign canary reflection check on allowlisted targets.
// It NEVER sends executable payloads — only a random marker and harmless punctuation to test escaping.
func NewProbeReflectionHandler(client *SafeClient) mcp.ToolHandlerFor[ProbeReflectionInput, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, input ProbeReflectionInput) (*mcp.CallToolResult, any, error) {
		param := strings.TrimSpace(input.Param)
		if param == "" {
			return errorToolResult("param is required"), nil, nil
		}

		u, err := ValidateTargetURL(input.URL, client.Config())
		if err != nil {
			return errorToolResult(fmt.Sprintf("probe_reflection blocked: %s", err.Error())), nil, nil
		}
		if !IsProbeAllowed(u, client.Config()) {
			return errorToolResult(fmt.Sprintf(
				"active canary probe blocked for host %q: add it to REXSS_ALLOWED_HOSTS or set REXSS_ALLOW_ACTIVE_PROBE=true",
				u.Hostname(),
			)), nil, nil
		}

		prefix := randomCanaryPrefix()
		// Benign encoding probe: checks whether HTML metacharacters are reflected verbatim or escaped.
		probeChars := []string{"<", ">", "\"", "'"}
		marker := prefix + "_end"

		q := u.Query()
		q.Set(param, prefix+"<>\"'"+marker)
		probeURL := &url.URL{}
		*probeURL = *u
		probeURL.RawQuery = q.Encode()

		resp, err := client.Get(ctx, probeURL.String(), false)
		if err != nil {
			return errorToolResult(fmt.Sprintf("probe_reflection request failed: %s", err.Error())), nil, nil
		}

		csp := AnalyzeCSP(firstHeader(resp.Headers, "Content-Security-Policy"))
		refCtx := ClassifyReflectionContext(resp.Body, prefix, resp.ContentType)
		reflected := refCtx != "none"

		unescaped := []string{}
		if reflected {
			// Check verbatim presence of each metacharacter immediately following the unique prefix.
			verbatim := prefix + "<>\"'" + marker
			if strings.Contains(resp.Body, verbatim) {
				unescaped = append(unescaped, probeChars...)
			} else {
				// Inspect bounded slice after prefix for partial escaping.
				idx := strings.Index(resp.Body, prefix)
				endIdx := idx + len(prefix) + 40
				if endIdx > len(resp.Body) {
					endIdx = len(resp.Body)
				}
				segment := resp.Body[idx+len(prefix) : endIdx]
				if endPos := strings.Index(segment, marker); endPos >= 0 {
					segment = segment[:endPos]
				}
				for _, ch := range probeChars {
					if strings.Contains(segment, ch) {
						unescaped = append(unescaped, ch)
					}
				}
			}
		}

		out := ProbeReflectionResult{
			URL:                   u.String(),
			Param:                 param,
			ProbeToken:            prefix,
			StatusCode:            resp.StatusCode,
			ContentType:           resp.ContentType,
			Reflected:             reflected,
			Context:               refCtx,
			UnescapedChars:        unescaped,
			HTMLSpecialEscaped:    reflected && len(unescaped) == 0,
			CSPPresent:            csp.Present,
			CSPBlocksInline:       csp.BlocksInline,
			CSPStrengthScore:      csp.StrengthScore,
			ExecutableContextRisk: ComputeContextRisk(refCtx, unescaped, resp.ContentType, csp),
			EvidenceSnippet:       makeEvidenceSnippet(resp.Body, prefix, 60),
			ProbeAllowed:          true,
		}
		return jsonToolResult(out), nil, nil
	}
}

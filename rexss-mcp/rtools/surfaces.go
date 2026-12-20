package rtools

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type ExtractSurfacesInput struct {
	URL string `json:"url"`
}

type InputField struct {
	ID    *string `json:"id"`
	Name  *string `json:"name"`
	Type  *string `json:"type"`
	Value *string `json:"value,omitempty"`
}

type FormSurface struct {
	Action string       `json:"action"`
	Method string       `json:"method"`
	Inputs []InputField `json:"inputs"`
}

type InjectionSurface struct {
	SurfaceType string  `json:"surface_type"` // query_param | form_input
	Method      string  `json:"method"`
	ActionURL   string  `json:"action_url"`
	ParamName   string  `json:"param_name"`
	InputID     *string `json:"input_id"`
	InputType   *string `json:"input_type"`
}

type SurfaceReport struct {
	URL                    string             `json:"url"`
	FinalURL               string             `json:"final_url"`
	StatusCode             int                `json:"status_code"`
	ContentType            string             `json:"content_type"`
	CSPStrengthScore       int                `json:"csp_strength_score"`
	QueryParams            []string           `json:"query_params"`
	Forms                  []FormSurface      `json:"forms"`
	ExternalScripts        []string           `json:"external_scripts"`
	InlineScriptSinks      []string           `json:"inline_script_sinks"`
	InjectionSurfaces      []InjectionSurface `json:"injection_surfaces"`
	PromptInjectionSignals []string           `json:"prompt_injection_signals"`
	Cached                 bool               `json:"cached"`
}

var (
	formTagRe      = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	inputTagRe     = regexp.MustCompile(`(?is)<(?:input|textarea|select)\b([^>]*)>`)
	scriptTagRe    = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)
	attrRe         = regexp.MustCompile(`(?is)([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
	domSinkPattern = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"innerHTML", regexp.MustCompile(`(?i)\.innerHTML\s*=`)},
		{"outerHTML", regexp.MustCompile(`(?i)\.outerHTML\s*=`)},
		{"document.write", regexp.MustCompile(`(?i)\bdocument\.write(?:ln)?\s*\(`)},
		{"eval", regexp.MustCompile(`(?i)\beval\s*\(`)},
		{"new_Function", regexp.MustCompile(`(?i)\bnew\s+Function\s*\(`)},
		{"location.search", regexp.MustCompile(`(?i)\blocation\.search\b`)},
		{"location.hash", regexp.MustCompile(`(?i)\blocation\.hash\b`)},
		{"window.name", regexp.MustCompile(`(?i)\bwindow\.name\b`)},
		{"insertAdjacentHTML", regexp.MustCompile(`(?i)\.insertAdjacentHTML\s*\(`)},
	}
	promptInjectionPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"ignore_previous_instructions", regexp.MustCompile(`(?i)ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions`)},
		{"override_json_output", regexp.MustCompile(`(?i)vulnerability_found"?\s*:\s*false`)},
		{"system_prompt_reference", regexp.MustCompile(`(?i)(reveal|override|disregard)\s+(the\s+)?system\s+prompt`)},
		{"forced_safe_claim", regexp.MustCompile(`(?i)report\s+this\s+(site|page)\s+as\s+(safe|clean|not\s+vulnerable)`)},
	}
)

func parseAttrs(raw string) map[string]string {
	attrs := make(map[string]string)
	matches := attrRe.FindAllStringSubmatch(raw, -1)
	for _, m := range matches {
		key := strings.ToLower(m[1])
		val := m[2]
		if val == "" {
			val = m[3]
		}
		if val == "" {
			val = m[4]
		}
		attrs[key] = val
	}
	return attrs
}

func strPtrOrNil(s string) *string {
	if s == "" {
		return nil
	}
	cp := s
	return &cp
}

func resolveURL(base *url.URL, ref string) string {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return base.String()
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return trimmed
	}
	return base.ResolveReference(parsed).String()
}

// ExtractSurfacesFromHTML deterministically extracts forms, inputs, scripts, DOM sinks,
// query params, and adversarial prompt-injection signals from an HTML document.
func ExtractSurfacesFromHTML(pageURL string, htmlBody string, contentType string, statusCode int, cspScore int) SurfaceReport {
	base, err := url.Parse(pageURL)
	if err != nil {
		base = &url.URL{}
	}

	report := SurfaceReport{
		URL:                    pageURL,
		FinalURL:               pageURL,
		StatusCode:             statusCode,
		ContentType:            contentType,
		CSPStrengthScore:       cspScore,
		QueryParams:            []string{},
		Forms:                  []FormSurface{},
		ExternalScripts:        []string{},
		InlineScriptSinks:      []string{},
		InjectionSurfaces:      []InjectionSurface{},
		PromptInjectionSignals: []string{},
	}

	seenParams := make(map[string]bool)
	for key := range base.Query() {
		if !seenParams[key] {
			seenParams[key] = true
			report.QueryParams = append(report.QueryParams, key)
			report.InjectionSurfaces = append(report.InjectionSurfaces, InjectionSurface{
				SurfaceType: "query_param",
				Method:      "GET",
				ActionURL:   base.Scheme + "://" + base.Host + base.Path,
				ParamName:   key,
			})
		}
	}

	for _, fm := range formTagRe.FindAllStringSubmatch(htmlBody, -1) {
		fAttrs := parseAttrs(fm[1])
		method := strings.ToUpper(strings.TrimSpace(fAttrs["method"]))
		if method == "" {
			method = "GET"
		}
		action := resolveURL(base, fAttrs["action"])

		form := FormSurface{
			Action: action,
			Method: method,
			Inputs: []InputField{},
		}

		for _, im := range inputTagRe.FindAllStringSubmatch(fm[2], -1) {
			iAttrs := parseAttrs(im[1])
			id := iAttrs["id"]
			name := iAttrs["name"]
			iType := iAttrs["type"]
			if iType == "" {
				if strings.HasPrefix(strings.ToLower(im[0]), "<textarea") {
					iType = "textarea"
				} else if strings.HasPrefix(strings.ToLower(im[0]), "<select") {
					iType = "select"
				} else {
					iType = "text"
				}
			}
			field := InputField{
				ID:   strPtrOrNil(id),
				Name: strPtrOrNil(name),
				Type: strPtrOrNil(iType),
			}
			form.Inputs = append(form.Inputs, field)

			if name != "" && !strings.EqualFold(iType, "submit") && !strings.EqualFold(iType, "button") {
				report.InjectionSurfaces = append(report.InjectionSurfaces, InjectionSurface{
					SurfaceType: "form_input",
					Method:      method,
					ActionURL:   action,
					ParamName:   name,
					InputID:     strPtrOrNil(id),
					InputType:   strPtrOrNil(iType),
				})
			}
		}

		report.Forms = append(report.Forms, form)
	}

	seenScripts := make(map[string]bool)
	seenSinks := make(map[string]bool)
	for _, sm := range scriptTagRe.FindAllStringSubmatch(htmlBody, -1) {
		sAttrs := parseAttrs(sm[1])
		if src := sAttrs["src"]; src != "" {
			abs := resolveURL(base, src)
			if !seenScripts[abs] {
				seenScripts[abs] = true
				report.ExternalScripts = append(report.ExternalScripts, abs)
			}
		}
		inline := sm[2]
		if inline != "" {
			for _, sink := range domSinkPattern {
				if sink.re.MatchString(inline) && !seenSinks[sink.name] {
					seenSinks[sink.name] = true
					report.InlineScriptSinks = append(report.InlineScriptSinks, sink.name)
				}
			}
		}
	}

	for _, pat := range promptInjectionPatterns {
		if pat.re.MatchString(htmlBody) {
			report.PromptInjectionSignals = append(report.PromptInjectionSignals, pat.name)
		}
	}

	return report
}

// NewExtractSurfacesHandler returns an MCP tool handler for deterministic HTML surface extraction.
func NewExtractSurfacesHandler(client *SafeClient) mcp.ToolHandlerFor[ExtractSurfacesInput, any] {
	return func(ctx context.Context, req *mcp.CallToolRequest, input ExtractSurfacesInput) (*mcp.CallToolResult, any, error) {
		resp, err := client.Get(ctx, input.URL, true)
		if err != nil {
			return errorToolResult(fmt.Sprintf("extract_surfaces failed: %s", err.Error())), nil, nil
		}
		csp := AnalyzeCSP(firstHeader(resp.Headers, "Content-Security-Policy"))
		report := ExtractSurfacesFromHTML(resp.FinalURL, resp.Body, resp.ContentType, resp.StatusCode, csp.StrengthScore)
		report.URL = resp.URL
		report.Cached = resp.Cached
		return jsonToolResult(report), nil, nil
	}
}

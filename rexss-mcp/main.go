package main

import (
	"context"
	"fmt"
	"log"

	"github.com/kryshhzz/rexss-mcp/rtools"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func main() {
	log.Println("rexss mcp server starting ..")

	server := mcp.NewServer(&mcp.Implementation{
		Name:    "rexss",
		Version: "1.0.0",
	}, nil)

	// prompts
	server.AddPrompt(&mcp.Prompt{
		Name:        "check_xss_vulnerabilities",
		Description: "Asks the LLM to audit a website for XSS vulnerabilities, instructing it to use tools if needed.",
		// Arguments: []*mcp.PromptArgument{
		// 	{
		// 		Name:        "url",
		// 		Description: "The target website URL to evaluate (e.g., https://example.com)",
		// 		Required:    true,
		// 	},
		// },
	}, func(ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		// // Extract the target URL argument provided by the user
		// targetURL := req.Params.Arguments["url"]
		// if targetURL == "" {
		// 	return nil, fmt.Errorf("the 'url' argument is required")
		// }

		// Construct the systemic instructions telling the LLM what to check and how to use tools
		promptText := fmt.Sprintf(
			"Please check if the webpage that will be given by the user has any XSS (Cross-Site Scripting) vulnerabilities.\n\n" +
				"Follow this workflow:\n" +
				"1. First, use the available webpage-fetching tool to retrieve the target URL.\n" +
				"2. Analyze the returned webpage, including forms, input fields, query parameters, and other potential injection points.\n" +
				"3. If the returned content references external JavaScript files, fetch those files with the available tools when necessary.\n" +
				"4. If HTTP headers are relevant, use the available tools to inspect them.\n" +
				"5. Do not fetch the same URL or resource again if you already have a successful result for it, unless you need a different resource or the previous result was incomplete.\n" +
				"6. After gathering sufficient information, determine whether an XSS vulnerability is actually present and collect evidence for each confirmed finding.\n\n" +
				"Use only the tools that are actually available to you. Never invent or modify a tool name.\n\n" +
				"IMPORTANT: Return the final result as valid JSON only. Do not return Markdown, code fences, explanations, or any text outside the JSON object.\n\n" +
				"The JSON must follow this structure:\n" +
				"{\n" +
				"  \"vulnerability_found\": true,\n" +
				"  \"findings\": [\n" +
				"    {\n" +
				"      \"page\": \"https://example.com/page\",\n" +
				"      \"input_field\": {\n" +
				"        \"id\": \"search\",\n" +
				"        \"name\": \"q\",\n" +
				"        \"type\": \"text\"\n" +
				"      },\n" +
				"      \"vulnerability_type\": \"reflected_xss\",\n" +
				"      \"payload\": \"<PAYLOAD>\",\n" +
				"      \"evidence\": \"Brief explanation of the evidence confirming the vulnerability.\",\n" +
				"      \"confidence\": \"high\"\n" +
				"    }\n" +
				"  ]\n" +
				"}\n\n" +
				"If no XSS vulnerability is confirmed, return exactly this structure:\n" +
				"{\n" +
				"  \"vulnerability_found\": false,\n" +
				"  \"findings\": []\n" +
				"}\n\n" +
				"Rules for the JSON output:\n" +
				"- \"vulnerability_found\" must be a boolean.\n" +
				"- \"findings\" must be an array.\n" +
				"- Include one finding for each confirmed vulnerable input or injection point.\n" +
				"- Include the affected page URL.\n" +
				"- Include the input field id, name, and type when available. Use null when unavailable.\n" +
				"- Include the payload that demonstrated the vulnerability.\n" +
				"- Include concise evidence explaining why the input is vulnerable.\n" +
				"- \"confidence\" must be one of: \"low\", \"medium\", or \"high\".\n" +
				"- Do not claim an XSS vulnerability without sufficient evidence.\n" +
				"- If multiple inputs are vulnerable, include each one as a separate finding.",
		)

		return &mcp.GetPromptResult{
			Description: "Prompt template for orchestrating an XSS vulnerability audit",
			Messages: []*mcp.PromptMessage{
				{
					Role: "user",
					Content: &mcp.TextContent{
						Text: promptText,
					},
				},
			},
		}, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "fetch_webpage",
		Description: "Get html content of a webpage given its url",
	}, rtools.FetchWebPage)

	err := server.Run(context.Background(), &mcp.StdioTransport{})
	if err != nil {
		log.Fatal(err)
	}
}

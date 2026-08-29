package rtools

import (
	"context"
	"io"
	"log"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type FetchPageInput struct {
	URL string `json:"url"`
}

func FetchWebPage(ctx context.Context, req *mcp.CallToolRequest, input FetchPageInput) (*mcp.CallToolResult, any, error) {

	var result string = "no website found"

	log.Println("sending request")
	resp, err := http.Get(input.URL)
	if err != nil {
		result = "error sending request " + err.Error()
	} else {
		defer resp.Body.Close()

		body, err := io.ReadAll(resp.Body)
		if err != nil {
			result = "cannot read body"
		} else {
			result = string(body)
		}
	}

	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{
				Text: result,
			},
		},
	}, nil, nil
}

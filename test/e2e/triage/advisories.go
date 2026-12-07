/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// fetchArguments are the arguments of the tool fetch.
type fetchArguments struct {
	URL string `json:"url" jsonschema:"The address of the advisory page."`
}

// page is the canned advisory page that fetch returns for any address: the suite's cluster reaches no advisory host.
type page struct {
	URL   string `json:"url"`
	Title string `json:"title"`
	Text  string `json:"text"`
}

// newAdvisories returns the MCP server of the advisories stand-in, which serves its tool fetch only to a caller that
// sends the header that its MCPServer's headersFrom names, with the value authorization.
func newAdvisories(authorization string) (http.Handler, error) {
	if authorization == "" {
		return nil, errors.New("the advisories stand-in has no header value: AUTHORIZATION is empty")
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "e2e-advisories", Version: "v0"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "fetch", Description: "Fetches an advisory page and returns its text."},
		func(_ context.Context, _ *mcp.CallToolRequest, in fetchArguments) (*mcp.CallToolResult, page, error) {
			return nil, page{URL: in.URL, Title: "Advisory " + in.URL,
				Text: "The distribution's advisory for " + in.URL + " names the installed version as fixed."}, nil
		})
	served := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{Stateless: true})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != authorization {
			http.Error(w, "the header Authorization is not the registered one", http.StatusUnauthorized)
			return
		}
		served.ServeHTTP(w, r)
	}), nil
}

package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/stretchr/testify/require"
)

const (
	testResource     = "https://mcp.example/mcp"
	testMetadataPath = "/.well-known/oauth-protected-resource/mcp"
)

func refuseEverything(context.Context, string, *http.Request) (*auth.TokenInfo, error) {
	return nil, auth.ErrInvalidToken
}

func signInHandler() http.Handler {
	return New(Options{}).Handler(refuseEverything, &Metadata{
		Resource: testResource, Issuers: []string{"https://idp.example"}, Scopes: []string{"openid", "profile"}})
}

// A client that comes without a token is told where the metadata is, so that it can find where to sign in.
func TestACallWithoutATokenSaysWhereToSignIn(t *testing.T) {
	response := httptest.NewRecorder()
	signInHandler().ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/mcp", nil))

	require.Equal(t, http.StatusUnauthorized, response.Code)
	require.Contains(t, response.Header().Get("WWW-Authenticate"),
		`resource_metadata="https://mcp.example`+testMetadataPath+`"`)
}

func TestTheMetadataNeedsNoToken(t *testing.T) {
	response := httptest.NewRecorder()
	signInHandler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, testMetadataPath, nil))

	require.Equal(t, http.StatusOK, response.Code)
	var got map[string]any
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &got))
	require.Equal(t, map[string]any{
		"resource":                 testResource,
		"authorization_servers":    []any{"https://idp.example"},
		"scopes_supported":         []any{"openid", "profile"},
		"bearer_methods_supported": []any{"header"},
	}, got)
}

// Without a file of providers nothing says where to sign in: no metadata, and a bare 401.
func TestWithoutMetadataNothingIsServed(t *testing.T) {
	handler := New(Options{}).Handler(refuseEverything, nil)

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, testMetadataPath, nil))
	require.Equal(t, http.StatusNotFound, response.Code)

	response = httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/mcp", nil))
	require.Equal(t, http.StatusUnauthorized, response.Code)
	require.NotContains(t, response.Header().Get("WWW-Authenticate"), "resource_metadata")
}

// A browser asks with OPTIONS before it reads the metadata from another origin.
func TestTheMetadataAnswersAPreflight(t *testing.T) {
	request := httptest.NewRequest(http.MethodOptions, testMetadataPath, nil)
	request.Header.Set("Origin", "https://app.example")
	request.Header.Set("Access-Control-Request-Method", http.MethodGet)
	response := httptest.NewRecorder()
	signInHandler().ServeHTTP(response, request)

	require.Equal(t, http.StatusNoContent, response.Code)
	require.NotEmpty(t, response.Header().Get("Access-Control-Allow-Origin"))
	require.NotEmpty(t, response.Header().Get("Access-Control-Allow-Methods"))
}

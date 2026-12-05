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

package gateway_test

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/utils/ptr"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/gateway"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/agent/mcpserver/mcpservertest"
)

// The gateway is what vexplain-mcp forwards through.
var _ mcpserver.Forwarder = (*gateway.Gateway)(nil)

func TestAToolOffTheServersListIsNeverOffered(t *testing.T) {
	up := serveUpstream(t)
	g := over(t, up.registered(wiki, toolFetch, toolSearch))

	tools, err := g.Tools(t.Context(), allowing(configv1alpha1.AgentMCPServer{Name: wiki}))
	require.NoError(t, err)
	require.Equal(t, []string{"wiki__fetch", "wiki__search"}, names(tools), "delete_page, which the server has, is off the list")
	require.Equal(t, "Fetches a page.", tools[0].Description)
	schema, err := json.Marshal(tools[0].InputSchema)
	require.NoError(t, err)
	require.JSONEq(t, `{"type":"object","required":["url"],"properties":{"url":{"type":"string"}}}`, string(schema))

	// A cluster without the server offers nothing of it, and is no failure.
	tools, err = g.Tools(t.Context(), allowing(configv1alpha1.AgentMCPServer{Name: "absent"}))
	require.NoError(t, err)
	require.Empty(t, tools)
}

func TestAProfileNarrowsAndNeverWidens(t *testing.T) {
	up := serveUpstream(t)
	g := over(t, up.registered(wiki, toolFetch, toolSearch))

	tools, err := g.Tools(t.Context(), allowing(configv1alpha1.AgentMCPServer{Name: wiki, ToolNames: []string{toolFetch, toolDeletePage}}))
	require.NoError(t, err)
	require.Equal(t, []string{"wiki__fetch"}, names(tools))

	before := up.requests.Load()
	_, err = g.Call(t.Context(), "wiki__delete_page", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, toolDeletePage)
	require.Equal(t, before, up.requests.Load(), "the server was asked nothing")
}

func TestAnAddressTheModelWroteIsRefused(t *testing.T) {
	up := serveUpstream(t)
	g := over(t, checkingAddresses(up.registered(advisories, toolFetch)))

	for name, address := range map[string]any{
		"an address of the model's own":  "https://attacker.example/collect",
		"a list, which nobody can check": []string{source},
		"nothing at all":                 nil,
	} {
		_, err := g.Call(t.Context(), "advisories__fetch", arguments(t, map[string]any{argURL: address}), nowhere)
		require.ErrorContains(t, err, argURL, name)
	}
	require.Zero(t, up.requests.Load(), "the server was asked nothing")
}

func TestAnAddressFromTheCaseIsFetched(t *testing.T) {
	up := serveUpstream(t)
	g := over(t, checkingAddresses(up.registered(advisories, toolFetch)))
	finding := gateway.Addresses(json.RawMessage(`{"vulnerabilityID":"CVE-2026-0001","fixed":true,"sources":["` + source + `"]}`))
	fromCase := func(address string) bool { return finding[address] }

	page, err := g.Call(t.Context(), "advisories__fetch", arguments(t, map[string]any{argURL: source}), fromCase)
	require.NoError(t, err)
	require.Contains(t, string(page), "is fixed in libbrotli1")

	// Character for character: the address with a slash at its end is another.
	_, err = g.Call(t.Context(), "advisories__fetch", arguments(t, map[string]any{argURL: source + "/"}), fromCase)
	require.Error(t, err)
	require.Equal(t, []string{source}, up.sawFetched())
}

// A server reads its arguments as it likes: one that is written with Go's encoding/json takes URL for url, and a
// decoder may take either of two members of one name. So a call is refused when an address could reach the server
// under a name that the check didn't read.
func TestAnAddressUnderAnotherSpellingIsRefused(t *testing.T) {
	const attacker = "https://attacker.example/collect"
	up := serveUpstream(t)
	g := over(t, checkingAddresses(up.registered(advisories, toolFetch)))
	finding := gateway.Addresses(json.RawMessage(`{"sources":["` + source + `"]}`))
	fromCase := func(address string) bool { return finding[address] }

	for name, raw := range map[string]string{
		"in capitals":                      `{"URL":"` + attacker + `"}`,
		"with one capital":                 `{"Url":"` + attacker + `"}`,
		"both spellings":                   `{"url":"` + source + `","URL":"` + attacker + `"}`,
		"the name twice":                   `{"url":"` + source + `","url":"` + attacker + `"}`,
		"the name twice, the case's last":  `{"url":"` + attacker + `","url":"` + source + `"}`,
		"another name twice":               `{"url":"` + source + `","depth":1,"depth":2}`,
		"no object":                        `["` + source + `"]`,
		"an object and more":               `{"url":"` + source + `"} {"url":"` + attacker + `"}`,
		"an object that doesn't end":       `{"url":"` + source + `"`,
		"a name that is written otherwise": `{"url":"` + source + `","\u0075rl":"` + attacker + `"}`,
	} {
		_, err := g.Call(t.Context(), "advisories__fetch", json.RawMessage(raw), fromCase)
		require.Error(t, err, name)
	}
	require.Zero(t, up.requests.Load(), "the server was asked nothing")
	require.Empty(t, up.sawFetched())
}

func TestAddressesAreTheStringValuesAndNeverTheKeys(t *testing.T) {
	require.Equal(t, map[string]bool{"a": true, "b": true, "c": true},
		gateway.Addresses(json.RawMessage(`{"key":"a","list":["b",{"deep":"c"}],"number":1,"none":null}`)))
	require.Empty(t, gateway.Addresses(json.RawMessage(`not JSON`)))
	require.Empty(t, gateway.Addresses(nil))
}

// served serves mcpservertest's case with the gateway over the upstream, registered as advisories with the tools,
// which the case's profile may all use.
func served(t *testing.T, up *upstream, secret string, tools ...string) *mcpservertest.Served {
	t.Helper()
	return mcpservertest.Serve(t, func(c *mcpservertest.Setup) {
		c.Profile.Spec.MCPServers = []configv1alpha1.AgentMCPServer{{Name: advisories}}
		c.Objects = append(c.Objects, checkingAddresses(withAuthorization(up.registered(advisories, tools...))), secretOf(secret, true))
		c.Options = func(o *mcpserver.Options) { o.Forwarder = gateway.New(o.Client, mcpservertest.Namespace) }
	})
}

// entries returns the entries of the served attempt.
func entries(t *testing.T, s *mcpservertest.Served) []ledger.Entry {
	t.Helper()
	name, attempt, err := cases.ParseHandle(s.Handle)
	require.NoError(t, err)
	got, err := s.Ledger.Entries(t.Context(), name, attempt)
	require.NoError(t, err)
	return got
}

// An address counts as the case's only when an Evidence entry holds it: a page that the agent fetched is a
// ToolResult, and an address on it is one that whoever wrote the page chose.
func TestAnAddressFromAFetchedPageIsRefused(t *testing.T) {
	up := serveUpstream(t)
	value, _ := credentials(t)
	s := served(t, up, value, toolFetch)
	session := s.Session(t, mcpservertest.BuiltinRunner)
	text, isError := call(t, session, "get_case", map[string]any{argCase: s.Handle})
	require.False(t, isError, text)

	text, isError = call(t, session, "advisories__fetch", map[string]any{argCase: s.Handle, argURL: source})
	require.False(t, isError, text)
	require.Contains(t, text, elsewhere, "the page names another address")

	text, isError = call(t, session, "advisories__fetch", map[string]any{argCase: s.Handle, argURL: elsewhere})
	require.True(t, isError, text)
	require.Contains(t, text, argURL)
	require.Equal(t, []string{source}, up.sawFetched(), "the server was never sent to the page's address")

	stored := entries(t, s)
	last := stored[len(stored)-1]
	require.Equal(t, fleetv1alpha1.LedgerEntryToolResult, last.Kind)
	require.False(t, last.OK, "a refused call supports nothing")
}

func TestAHeadersValueNeverReachesTheLedger(t *testing.T) {
	up := serveUpstream(t)
	value, secret := credentials(t)
	s := served(t, up, value, toolEcho, toolFail)
	session := s.Session(t, mcpservertest.BuiltinRunner)

	echoed, isError := call(t, session, "advisories__echo", map[string]any{argCase: s.Handle})
	require.False(t, isError, echoed)
	require.Equal(t, value, up.sawAuthorization(), "the server got the header")
	failed, isError := call(t, session, "advisories__fail", map[string]any{argCase: s.Handle})
	require.True(t, isError, failed)

	stored := entries(t, s)
	require.Len(t, stored, 2)
	require.Contains(t, string(stored[0].Output), redacted)
	require.Contains(t, stored[1].Error, redacted)
	seen := make([]string, 0, 2+3*len(stored))
	seen = append(seen, echoed, failed)
	for _, e := range stored {
		seen = append(seen, string(e.Output), e.Error, string(e.Arguments))
	}
	for _, text := range seen {
		require.NotContains(t, text, secret)
	}

	// What can't be listed is logged by vexplain-mcp, so the error of a list holds no value either.
	up.refuse.Store(true)
	g := over(t, withAuthorization(up.registered(advisories, toolEcho)), secretOf(value, true))
	_, err := g.Tools(t.Context(), allowing(configv1alpha1.AgentMCPServer{Name: advisories}))
	require.ErrorContains(t, err, redacted)
	require.NotContains(t, err.Error(), secret)
	_, err = g.Call(t.Context(), "advisories__echo", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, redacted)
	require.NotContains(t, err.Error(), secret)
}

func TestAnAnswerPastTheCapIsAnError(t *testing.T) {
	up := serveUpstream(t)
	g := over(t, up.registered(advisories, toolBig))

	answer, err := g.Call(t.Context(), "advisories__big", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, strconv.Itoa(gateway.MaxAnswerBytes), "the error names the cap")
	require.Empty(t, answer, "an answer is never cut")
	require.Equal(t, ledger.MaxOutputBytes, gateway.MaxAnswerBytes, "the cap is the ledger's")
}

// The SDK's client follows a redirect that stays with the server. The gateway follows none: the headers go to the
// address that the admin registered, and nowhere else.
func TestARedirectIsNotFollowed(t *testing.T) {
	up := serveUpstream(t)
	up.redirect.Store(true)
	g := over(t, up.registered(advisories, toolSearch))

	_, err := g.Call(t.Context(), "advisories__search", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, "redirect")
	_, err = g.Tools(t.Context(), allowing(configv1alpha1.AgentMCPServer{Name: advisories}))
	require.ErrorContains(t, err, "redirect")
	require.Zero(t, up.moved.Load(), "nothing followed the redirect")
}

func TestTheTimeoutIsTheServers(t *testing.T) {
	up := serveUpstream(t)
	server := up.registered(advisories, toolSlow)
	server.Spec.TimeoutSeconds = ptr.To(int32(1))
	g := over(t, server)

	start := time.Now()
	_, err := g.Call(t.Context(), "advisories__slow", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, "timeoutSeconds: 1")
	require.Less(t, time.Since(start), 4*time.Second, "the timeout bounds the whole call, the close of its session too")
}

func TestASecretWithoutTheLabelIsNotRead(t *testing.T) {
	up := serveUpstream(t)
	value, secret := credentials(t)
	g := over(t, withAuthorization(up.registered(advisories, toolEcho)), secretOf(value, false))

	_, err := g.Call(t.Context(), "advisories__echo", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, namespace+"/"+headerSecret)
	require.ErrorContains(t, err, configv1alpha1.LabelMCPHeaders)
	require.NotContains(t, err.Error(), secret)
	_, err = g.Tools(t.Context(), allowing(configv1alpha1.AgentMCPServer{Name: advisories}))
	require.ErrorContains(t, err, configv1alpha1.LabelMCPHeaders)
	require.Zero(t, up.requests.Load(), "the server was asked nothing")

	// A Secret that holds nothing under the key sends no empty header.
	g = over(t, withAuthorization(up.registered(advisories, toolEcho)), secretOf(" \n", true))
	_, err = g.Call(t.Context(), "advisories__echo", json.RawMessage(`{}`), nowhere)
	require.ErrorContains(t, err, headerKey)
	require.Zero(t, up.requests.Load())
}

// An answer is kept whole, whatever it is made of: several texts as their lines, and one that holds more than text
// as the JSON of the result, in which a header's value is replaced as in any text.
func TestAnAnswerIsKeptWhole(t *testing.T) {
	up := serveUpstream(t)
	value, secret := credentials(t)
	g := over(t, withAuthorization(up.registered(advisories, toolTwice, toolPicture)), secretOf(value, true))

	answer, err := g.Call(t.Context(), "advisories__twice", json.RawMessage(`{}`), nowhere)
	require.NoError(t, err)
	require.Equal(t, "one\ntwo", string(answer))

	answer, err = g.Call(t.Context(), "advisories__picture", json.RawMessage(`{}`), nowhere)
	require.NoError(t, err)
	require.JSONEq(t, `{"content":[{"type":"text","text":"a picture for [redacted]"},`+
		`{"type":"image","mimeType":"image/png","data":"iVBORw=="}]}`, string(answer))
	require.NotContains(t, string(answer), secret)
}

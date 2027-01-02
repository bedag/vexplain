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

// Package mcpservertest serves one running case through vexplain-mcp for tests: the case's objects in a fake
// Kubernetes API, a ledger in memory, fake evidence, and the server over TLS, with tokens that name whom a test wants.
package mcpservertest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clocktesting "k8s.io/utils/clock/testing"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	configv1beta1 "github.com/bedag/vexplain/api/config/v1beta1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	triagev1alpha1 "github.com/bedag/vexplain/api/triage/v1alpha1"
	"github.com/bedag/vexplain/internal/agent/cases"
	"github.com/bedag/vexplain/internal/agent/evidence"
	"github.com/bedag/vexplain/internal/agent/identity"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/mcpserver"
	"github.com/bedag/vexplain/internal/apitest"
)

// What the case of Default is made of.
const (
	Namespace    = "vexplain-system"
	Playbook     = "container-cves"
	Profile      = "default"
	FindingsType = "ch.bedag.vexplain.vulnerable-packages.v1"
	SBOMType     = "ch.bedag.vexplain.sbom.v1"
	PresenceType = "ch.bedag.vexplain.presence.v1"
	Source       = "scanner"
	// SBOMName and PresenceName are what the playbook calls the two types.
	SBOMName     = "sbom"
	PresenceName = "presence"
	// Context is the note of the case's Investigation.
	Context = "Only images that serve HTTP/2 are affected."
)

// BuiltinRunner is the caller that vexplain's own runner is.
var BuiltinRunner = identity.ServiceAccountName(Namespace, "vexplain-agent")

// Start is when the case of Default was handed out, and what the served clock says until a test sets it.
var Start = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// Subject is what the case of Default is about.
func Subject() triagev1alpha1.Subject {
	return triagev1alpha1.Subject{Group: "vexplain.bedag.ch", Kind: "Image", Name: "sha256:aa11"}
}

// FindingKey is the key of the finding of the case of Default.
func FindingKey() map[string]string {
	return map[string]string{"vulnerabilityID": "CVE-2026-0001", "packageID": "pkg:deb/debian/libbrotli1@1.0.9"}
}

// Setup is what a served case starts from. A test changes it before Serve serves it.
type Setup struct {
	Assessment    *triagev1alpha1.Assessment
	Playbook      *configv1beta1.Playbook
	Profile       *configv1alpha1.AgentProfile
	Investigation *triagev1alpha1.Investigation
	// Objects are more objects of the Kubernetes API and of the hub: ConfigMaps and Results.
	Objects []client.Object
	// Records are the hub's evidence, and Types what its catalog says of their types.
	Records []evidence.Record
	Types   map[string]evidence.Type
	// Rows are the hub's evidence as rows, those of entries. The hub has a type's rows only where one is of the type.
	Rows []fleetv1beta1.EvidenceRow
	// Options changes what the server is built over, after the fixture filled it in: a Forwarder, or a Reader or a
	// Ledger around the fixture's own.
	Options func(*mcpserver.Options)
	// Server changes the server after it is built, before it serves: a test adds a tool of its own.
	Server func(*mcpserver.Server)
}

// Default returns a case that runs: attempt 1 of one finding of the playbook on an image, handed to vexplain's own
// runner at Start, under the profile that its status names. Its playbook has a findings line, includes the SBOM and
// lets the agent ask for the presence record, and its triage section is checked and valid; the hub holds a fresh record
// of each of the three types, and two warn results of the case.
func Default() *Setup {
	subject, key := Subject(), FindingKey()
	ref := cases.Ref(subject)
	image := schema.GroupKind{Group: subject.Group, Kind: subject.Kind}
	investigation := &triagev1alpha1.Investigation{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "brotli", UID: "5b0c1f8e-0000-4000-8000-000000000001"},
		Spec: triagev1alpha1.InvestigationSpec{
			PlaybookRef: triagev1alpha1.PlaybookReference{Name: Playbook}, MaxCases: 50, Context: ptr.To(Context)},
	}
	setup := &Setup{
		Playbook: &configv1beta1.Playbook{
			ObjectMeta: metav1.ObjectMeta{Name: Playbook},
			Status: configv1beta1.PlaybookStatus{Conditions: []metav1.Condition{{Type: configv1beta1.ConditionTriageValid,
				Status: metav1.ConditionTrue, Reason: configv1beta1.ReasonValid, LastTransitionTime: metav1.NewTime(Start)}}},
			Spec: configv1beta1.PlaybookSpec{
				Subject: configv1beta1.GroupKind{Group: ptr.To(subject.Group), Kind: subject.Kind},
				Findings: &configv1beta1.PlaybookFindings{
					Type: FindingsType, Each: "vulnerabilities", Key: []string{"vulnerabilityID", "packageID"}},
				Triage: &configv1beta1.PlaybookTriage{
					AgentProfileRef: configv1beta1.AgentProfileReference{Name: Profile},
					Instructions:    &configv1beta1.Instructions{Inline: ptr.To("Check whether the fix is installed.")},
					Evidence: &configv1beta1.TriageEvidence{
						Include:  []configv1beta1.TriageEvidenceType{{Name: SBOMName, Type: SBOMType}},
						OnDemand: []configv1beta1.TriageEvidenceType{{Name: PresenceName, Type: PresenceType}},
					},
					Validations: []configv1beta1.TriageValidation{{
						Name:       "pass-cites-the-sbom",
						Expression: `proposal.cited.exists(e, e.kind == "Evidence" && !e.stale && e.type == "` + SBOMType + `")`,
						Message:    "A pass must cite the SBOM.",
					}},
				},
			},
		},
		Profile: &configv1alpha1.AgentProfile{
			ObjectMeta: metav1.ObjectMeta{Name: Profile},
			Spec: configv1alpha1.AgentProfileSpec{
				Runner: configv1alpha1.AgentRunner{Type: configv1alpha1.RunnerBuiltin,
					Builtin: &configv1alpha1.BuiltinRunner{ModelRef: configv1alpha1.ModelConfigReference{Name: Profile}}},
				Instructions: &configv1beta1.Instructions{Inline: ptr.To("Write for an operator on call.")},
			},
		},
		Investigation: investigation,
		Assessment: &triagev1alpha1.Assessment{
			ObjectMeta: metav1.ObjectMeta{Name: triagev1alpha1.CaseName(Playbook, subject, key),
				UID: "a1b2c3d4-0000-4000-8000-000000000002"},
			Spec: triagev1alpha1.AssessmentSpec{
				PlaybookRef: triagev1alpha1.PlaybookReference{Name: Playbook}, Subject: subject, FindingKey: key},
			Status: triagev1alpha1.AssessmentStatus{
				Attempt:      ptr.To(int32(1)),
				StartTime:    ptr.To(metav1.NewTime(Start)),
				AgentProfile: ptr.To(Profile),
				InvestigationRef: &triagev1alpha1.InvestigationReference{
					Namespace: investigation.Namespace, Name: investigation.Name, UID: string(investigation.UID)},
				Conditions: []metav1.Condition{{Type: configv1beta1.ConditionReady, Status: metav1.ConditionFalse,
					Reason: triagev1alpha1.ReasonRunning, LastTransitionTime: metav1.NewTime(Start)}},
			},
		},
		Records: []evidence.Record{
			{Name: "findings", Type: FindingsType, Source: Source, Subject: ref, Time: Start, CoveragePercent: ptr.To(int32(100)),
				Data: json.RawMessage(`{"vulnerabilities":[{"vulnerabilityID":"CVE-2026-0001",` +
					`"packageID":"pkg:deb/debian/libbrotli1@1.0.9","fixedVersion":"1.0.9-2+deb12u2",` +
					`"sources":["https://security.example/CVE-2026-0001"]}]}`)},
			{Name: "sbom", Type: SBOMType, Source: Source, Subject: ref, Time: Start, CoveragePercent: ptr.To(int32(100)),
				Data: json.RawMessage(`{"distribution":"debian-12","packages":[{"name":"base-files","version":"12.4"},` +
					`{"name":"libc6","version":"2.36-9"},{"name":"zlib1g","version":"1:1.2.13"},` +
					`{"name":"libbrotli1","version":"1.0.9-2+deb12u2"}]}`)},
			{Name: "presence", Type: PresenceType, Source: "workloads", Cluster: ptr.To("cluster-a"), Subject: ref, Time: Start,
				Data: json.RawMessage(`{"workloads":[{"namespace":"shop","name":"web","labels":{"owner":"team-a"}}]}`)},
		},
		Types: map[string]evidence.Type{
			FindingsType: {Subjects: []schema.GroupKind{image}},
			SBOMType:     {Subjects: []schema.GroupKind{image}},
			PresenceType: {Subjects: []schema.GroupKind{image}, Withheld: []string{"/workloads/*/labels"}},
		},
	}
	for _, name := range []string{"web", "api"} {
		result := &fleetv1beta1.Result{
			Playbook: Playbook, Subject: ref, Finding: key, Outcome: fleetv1beta1.OutcomeWarn, Time: metav1.NewTime(Start),
			Resource: fleetv1beta1.ObjectRef{Cluster: ptr.To("cluster-a"), Group: ptr.To("apps"), Kind: "Deployment",
				Namespace: ptr.To("shop"), Name: name},
		}
		result.Name = fleetv1beta1.ResultName(Playbook, result.Subject, key, result.Resource)
		result.Labels = result.DerivedLabels()
		setup.Objects = append(setup.Objects, result)
	}
	return setup
}

// Served is a case that vexplain-mcp serves.
type Served struct {
	// Client is the fake Kubernetes API and hub, which hold the case's objects.
	Client client.Client
	Ledger ledger.Ledger
	// Evidence is the hub's evidence, to which a test may add.
	Evidence *evidence.Fake
	Clock    *clocktesting.FakePassiveClock
	// Disabled is the agent's switch.
	Disabled *atomic.Bool
	// URL is the server's endpoint, and HTTP a client that trusts its certificate and carries no token.
	URL  string
	HTTP *http.Client
	// Assessment is the case's Assessment as the test set it up, and Handle the handle of its attempt.
	Assessment *triagev1alpha1.Assessment
	Handle     string

	mu     sync.Mutex
	tokens map[string]caller // who each token names
}

// caller is who a token names: a user, and the groups that the API server would give it.
type caller struct {
	name   string
	groups []string
}

// withRows returns c, whose lists of evidence rows answer as the hub's do: those of rows that the field selector
// chooses, two a page. The fake client chooses by a field only with an index.
func withRows(c client.WithWatch, rows []fleetv1beta1.EvidenceRow) client.WithWatch {
	return interceptor.NewClient(c, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			into, ok := list.(*fleetv1beta1.EvidenceRowList)
			if !ok {
				return c.List(ctx, list, opts...)
			}
			o := (&client.ListOptions{}).ApplyOptions(opts)
			// The hub gets the selector as text, and reads it back.
			selector, err := fields.ParseSelector(o.FieldSelector.String())
			if err != nil {
				return apierrors.NewBadRequest(err.Error())
			}
			asked, _ := selector.RequiresExactMatch("type")
			known := false
			var chosen []fleetv1beta1.EvidenceRow
			for _, row := range rows {
				held := fields.Set{"type": row.Type, "each": *row.Each}
				known = known || row.Type == asked
				var data map[string]any
				if err := json.Unmarshal(row.Data.Raw, &data); err != nil {
					return err
				}
				entry, _ := data[*row.Each].(map[string]any)
				for field, value := range entry {
					held["data."+*row.Each+"."+field] = fmt.Sprint(value)
				}
				if selector.Matches(held) {
					chosen = append(chosen, row)
				}
			}
			if !known {
				return apierrors.NewBadRequest("there is no such evidence type")
			}
			start, _ := strconv.Atoi(o.Continue)
			end := min(start+2, len(chosen))
			if into.Items = chosen[start:end]; end < len(chosen) {
				into.Continue = strconv.Itoa(end)
			}
			return nil
		},
	})
}

// Serve serves the case of Default, as prepare changed it, until the test ends.
func Serve(t *testing.T, prepare ...func(*Setup)) *Served {
	t.Helper()
	setup := Default()
	for _, p := range prepare {
		p(setup)
	}
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{
		corev1.AddToScheme, configv1alpha1.AddToScheme, configv1beta1.AddToScheme, triagev1alpha1.AddToScheme, fleetv1alpha1.AddToScheme, fleetv1beta1.AddToScheme,
	} {
		require.NoError(t, add(scheme))
	}
	objects := append([]client.Object{setup.Assessment, setup.Playbook, setup.Profile, setup.Investigation}, setup.Objects...)
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...).Build()
	s := &Served{
		Client:     c,
		Ledger:     ledger.NewMemory(),
		Evidence:   &evidence.Fake{},
		Clock:      clocktesting.NewFakePassiveClock(Start),
		Disabled:   &atomic.Bool{},
		Assessment: setup.Assessment,
		Handle:     cases.Handle(setup.Assessment.Name, setup.Assessment.UID, ptr.Deref(setup.Assessment.Status.Attempt, 0)),
		tokens:     map[string]caller{},
	}
	for _, r := range setup.Records {
		s.Evidence.Put(r)
	}
	for evidenceType, served := range setup.Types {
		s.Evidence.Serve(evidenceType, served)
	}
	options := mcpserver.Options{
		Client: s.Client, Reader: s.Client, Hub: apitest.Paged(withRows(c, setup.Rows)), Ledger: s.Ledger, Evidence: s.Evidence,
		BuiltinRunner: BuiltinRunner, OperatorNamespace: Namespace, Clock: s.Clock,
		Disabled: func(context.Context) (bool, error) { return s.Disabled.Load(), nil },
	}
	if setup.Options != nil {
		setup.Options(&options)
	}
	built := mcpserver.New(options)
	if setup.Server != nil {
		setup.Server(built)
	}
	server := httptest.NewTLSServer(built.Handler(s.verify, nil))
	t.Cleanup(server.Close)
	s.URL, s.HTTP = server.URL+"/mcp", server.Client()
	return s
}

// verify names the caller that Token made the token for, and refuses every other token.
func (s *Served) verify(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	who, ok := s.tokens[token]
	if !ok {
		return nil, fmt.Errorf("%w: nobody was given the token", auth.ErrInvalidToken)
	}
	return &auth.TokenInfo{UserID: who.name, Extra: map[string]any{"groups": who.groups}}, nil
}

// Token returns a new token that names the user, with the groups, to the server.
func (s *Served) Token(t *testing.T, user string, groups ...string) string {
	t.Helper()
	raw := make([]byte, 16)
	_, err := rand.Read(raw)
	require.NoError(t, err)
	token := hex.EncodeToString(raw)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[token] = caller{name: user, groups: groups}
	return token
}

// bearer adds the token that token returns to every request.
type bearer struct {
	token func() string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token())
	return b.next.RoundTrip(r)
}

// Session connects the SDK's client to the server as the user, with the groups, until the test ends.
func (s *Served) Session(t *testing.T, user string, groups ...string) *mcp.ClientSession {
	t.Helper()
	token := s.Token(t, user, groups...)
	return s.Connect(t, func() string { return token }, nil, nil)
}

// Connect connects the SDK's client, with the client's options, such as one that can ask a person, to the server
// with the session's, such as an older protocol, until the test ends. Each request carries the token that token
// returns then, so that a test can renew it.
func (s *Served) Connect(t *testing.T, token func() string, clientOptions *mcp.ClientOptions,
	options *mcp.ClientSessionOptions) *mcp.ClientSession {
	t.Helper()
	httpClient := &http.Client{Transport: bearer{token: token, next: s.HTTP.Transport}}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "v0"}, clientOptions).Connect(t.Context(),
		&mcp.StreamableClientTransport{Endpoint: s.URL, HTTPClient: httpClient, DisableStandaloneSSE: true}, options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = session.Close() })
	return session
}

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

package api_test

import (
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	fleetv1beta1 "github.com/bedag/vexplain/api/fleet/v1beta1"
	"github.com/bedag/vexplain/internal/agent/ledger"
	"github.com/bedag/vexplain/internal/agent/ledger/api"
	"github.com/bedag/vexplain/internal/agent/ledger/ledgertest"
	"github.com/bedag/vexplain/internal/agent/proposal"
	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/server/servertest"
	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/apitest"
)

// hub starts a hub API server for the test, with configure applied to its options, and returns its config.
func hub(t *testing.T, configure ...func(*server.Options)) *rest.Config {
	t.Helper()
	return servertest.Start(t, server.ModeHub, store.NewMemory(store.Options{History: 100, Buffer: 100}), configure...)
}

// newClient returns a new client of the hub of config, as a replica of vexplain-mcp has its own, whose lists of the hub's
// kinds must be paged.
func newClient(t *testing.T, config *rest.Config) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	require.NoError(t, fleetv1alpha1.AddToScheme(scheme))
	require.NoError(t, fleetv1beta1.AddToScheme(scheme))
	c, err := client.NewWithWatch(config, client.Options{Scheme: scheme})
	require.NoError(t, err)
	return apitest.Paged(c)
}

func TestTheLedgerInTheHubAPIServer(t *testing.T) {
	ledgertest.Run(t, func(t *testing.T) func() ledger.Ledger {
		config := hub(t)
		return func() ledger.Ledger { return api.New(newClient(t, config)) }
	})
}

// stored returns the LedgerEntry of the suite's run of attempt 1 with the ID.
func stored(t *testing.T, c client.Client, id string) *fleetv1alpha1.LedgerEntry {
	t.Helper()
	e := &fleetv1alpha1.LedgerEntry{Assessment: ledgertest.Assessment, Attempt: 1, ID: id}
	e.Identify()
	require.NoError(t, c.Get(t.Context(), client.ObjectKeyFromObject(e), e))
	return e
}

func output(t *testing.T, l ledger.Ledger, out []byte) ledger.Entry {
	t.Helper()
	e, err := l.Append(t.Context(), ledgertest.Assessment, 1, ledger.Entry{
		Kind: fleetv1alpha1.LedgerEntryToolResult, Tool: "read_evidence", OK: true, Output: out, Time: time.Now(),
	})
	require.NoError(t, err)
	return e
}

// An output above 64 KiB is stored gzipped, unless gzip makes it no smaller.
func TestAnOutputAboveTheThresholdIsStoredGzipped(t *testing.T) {
	c := newClient(t, hub(t))
	l := api.New(c)
	random := make([]byte, 100<<10)
	_, _ = rand.Read(random)
	for _, tc := range []struct {
		name    string
		out     []byte
		gzipped bool
	}{
		{"200 KiB of text", []byte(strings.Repeat("libbrotli1 1.0.9-2+deb12u2 installed\n", 200<<10/37)), true},
		{"64 KiB of text", []byte(strings.Repeat("a", 64<<10)), false},
		{"100 KiB that gzip makes no smaller", random, false},
	} {
		e := output(t, l, tc.out)
		obj := stored(t, c, e.ID)
		if tc.gzipped {
			require.Equal(t, fleetv1beta1.DataContentEncodingGzip, *obj.OutputContentEncoding, tc.name)
			require.Less(t, len(obj.Output), len(tc.out), tc.name)
		} else {
			require.Nil(t, obj.OutputContentEncoding, tc.name)
			require.Equal(t, tc.out, obj.Output, tc.name)
		}
		entries, err := l.Entries(t.Context(), ledgertest.Assessment, 1)
		require.NoError(t, err)
		require.Equal(t, tc.out, entries[len(entries)-1].Output, tc.name)
	}
}

func TestAnEntryThatTheServerRefusesForItsSizeIsTooLarge(t *testing.T) {
	l := api.New(newClient(t, hub(t, func(o *server.Options) { o.MaxRequestBytes = 1 << 20 })))
	random := make([]byte, 2<<20)
	_, _ = rand.Read(random)
	_, err := l.Append(t.Context(), ledgertest.Assessment, 1, ledger.Entry{
		Kind: fleetv1alpha1.LedgerEntryToolResult, Tool: "read_evidence", OK: true, Output: random, Time: time.Now(),
	})
	require.ErrorIs(t, err, ledger.ErrTooLarge)
}

// Two replicas that append a Submission at once can both write theirs; every reader takes the earlier.
func TestTheEarliestSubmissionIsTheRunsSubmission(t *testing.T) {
	c := newClient(t, hub(t))
	for i, message := range []string{"first", "second"} {
		output, err := json.Marshal(ledger.Submission{NoVerdict: &proposal.NoVerdict{Message: message}})
		require.NoError(t, err)
		e := &fleetv1alpha1.LedgerEntry{
			Assessment: ledgertest.Assessment, Attempt: 1, ID: []string{"ev-9", "ev-10"}[i],
			EntryKind: fleetv1alpha1.LedgerEntrySubmission, CallResult: fleetv1alpha1.CallSucceeded, Output: output,
			Time: metav1.Now(),
		}
		e.Identify()
		require.NoError(t, c.Create(t.Context(), e))
	}
	s, err := api.New(c).Submission(t.Context(), ledgertest.Assessment, 1)
	require.NoError(t, err)
	require.Equal(t, "first", s.NoVerdict.Message)
}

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

// Package servertest runs vexplain's API server in a test's process. Only tests import it.
package servertest

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	utilnet "k8s.io/apimachinery/pkg/util/net"
	genericoptions "k8s.io/apiserver/pkg/server/options"
	"k8s.io/client-go/rest"
	netutils "k8s.io/utils/net"

	"github.com/bedag/vexplain/internal/apiserver/server"
	"github.com/bedag/vexplain/internal/apiserver/store"
)

// Options returns the options of a server in a test: on a port and a certificate of its own, without the cluster that
// delegated authentication, delegated authorization and admission read.
func Options(t *testing.T) *server.Options {
	t.Helper()
	o := server.NewOptions()
	r := o.Recommended
	r.Authentication, r.Authorization, r.CoreAPI, r.Admission = nil, nil, nil, nil
	listener, port, err := genericoptions.CreateListener("tcp", "127.0.0.1:0", net.ListenConfig{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() }) // a server closes it already; a test that serves nothing doesn't
	r.SecureServing.Listener, r.SecureServing.BindPort = listener, port
	r.SecureServing.ServerCert.CertDirectory = t.TempDir()
	require.NoError(t, r.SecureServing.MaybeDefaultWithSelfSignedCerts("localhost", nil,
		[]net.IP{netutils.ParseIPSloppy("127.0.0.1")}))
	return o
}

// Start runs an API server of mode over s in the process until the test ends, with Options once configure has changed
// them, and returns its loopback client's config once /readyz answers. The hub keeps its kept kinds in a memory store of
// its own, which ends with the test, and its rows in a file of the test's temporary folder, unless configure sets
// another path. The test's cleanup waits for the server to stop, then closes the rows, before it closes s, which was
// opened first.
func Start(t *testing.T, mode server.Mode, s store.Store, configure ...func(*server.Options)) *rest.Config {
	t.Helper()
	var kept store.Store
	if mode == server.ModeHub {
		kept = store.NewMemory(server.StoreOptions)
	}
	return StartWithKept(t, mode, s, kept, configure...)
}

// StartWithKept runs a server as Start does, over kept too for the kinds that are kept.
func StartWithKept(t *testing.T, mode server.Mode, s, kept store.Store, configure ...func(*server.Options)) *rest.Config {
	t.Helper()
	o := Options(t)
	if mode == server.ModeHub {
		o.RowsSQLitePath = filepath.Join(t.TempDir(), "rows.db")
	}
	for _, f := range configure {
		f(o)
	}
	config, err := o.Config()
	require.NoError(t, err)
	r := o.Rows(s)
	if r != nil {
		t.Cleanup(func() { require.NoError(t, r.Close()) })
	}
	srv, err := server.New(mode, config, o.MaxListBytes, s, kept, r)
	require.NoError(t, err)
	loopback := config.LoopbackClientConfig
	transport, err := rest.TransportFor(loopback)
	require.NoError(t, err)
	ctx, stop := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- srv.PrepareRun().RunWithContext(ctx) }()
	t.Cleanup(func() {
		// A server that stops gives each idle HTTP/2 connection a second to end, unless its client has closed it before.
		// client-go shares one transport among the clients of a config, so this closes the connections of all of them. A
		// connection whose last request is just ending counts as idle only a moment later.
		for range 3 {
			utilnet.CloseIdleConnectionsFor(transport)
			time.Sleep(5 * time.Millisecond)
		}
		stop()
		require.NoError(t, <-stopped)
	})
	require.Eventually(t, func() bool { return ready(t.Context(), loopback) }, 30*time.Second, 20*time.Millisecond,
		"the server isn't ready")
	return loopback
}

// ready says whether the server of config answers GET /readyz with 200.
func ready(ctx context.Context, config *rest.Config) bool {
	c, err := rest.HTTPClientFor(config)
	if err != nil {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, config.Host+"/readyz", nil)
	if err != nil {
		return false
	}
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

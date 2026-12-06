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

// Package serving is how the triage plane's servers that ask for a token, vexplain-mcp and vexplain-agent, serve: over
// HTTPS alone, on every replica, beside a health path for the kubelet's probes, and only once the caches that their
// calls read have synced.
package serving

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/manager"
)

// SyncTimeout is how long the informers of the cached kinds get to sync, all together. It ends before the liveness
// probe gives up on a pod, so that a kind that can't sync stops the process with an error that names it.
const SyncTimeout = 30 * time.Second

// Informers is the part of the manager's cache that starts the informer of a kind and waits for its first sync.
type Informers interface {
	GetInformer(ctx context.Context, obj client.Object, opts ...cache.InformerGetOption) (cache.Informer, error)
}

// Synced starts the informer of every kind and waits until each has synced. A kind that doesn't sync within the time,
// as one that the role doesn't let the cache list or whose CRD isn't installed, is an error that names it.
func Synced(ctx context.Context, from Informers, kinds []client.Object, within time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	for _, kind := range kinds {
		if _, err := from.GetInformer(ctx, kind); err != nil {
			return fmt.Errorf("the cache of %T did not sync, so nothing is served: %w", kind, err)
		}
	}
	return nil
}

// WithHealth returns what the address serves: served, which asks for a token, and beside it the path of the kubelet's
// probes, which carry none. A probe learns that the server answers, and nothing else.
func WithHealth(served http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", served)
	mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
	return mux
}

// Server serves Handler, with the health path, over HTTPS on every replica, whoever leads. The manager starts it once
// its cache has started, and it listens only once the informer of every kind of Cached has synced: until then the
// address refuses connections, the pod isn't ready, and no call waits for a cache.
type Server struct {
	// Name names the server in the manager's log.
	Name string
	// Address is the address that it listens on.
	Address string
	// Informers is the manager's cache, and Cached the kinds that a call reads through it.
	Informers Informers
	Cached    []client.Object
	// Certificate returns the serving certificate, as it is now.
	Certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	Handler     http.Handler
}

// Start waits for the cached kinds, then listens on the address and serves until ctx ends, and lets the calls in
// flight finish. A kind that doesn't sync is its error, which stops the manager, and with it the process.
func (s *Server) Start(ctx context.Context) error {
	if err := Synced(ctx, s.Informers, s.Cached, SyncTimeout); err != nil {
		return err
	}
	listener, err := tls.Listen("tcp", s.Address, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.Certificate})
	if err != nil {
		return fmt.Errorf("listen on %s: %w", s.Address, err)
	}
	return (&manager.Server{
		Name:     s.Name,
		Server:   &http.Server{Handler: WithHealth(s.Handler), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute},
		Listener: listener,
	}).Start(ctx)
}

// NeedLeaderElection says that every replica serves.
func (*Server) NeedLeaderElection() bool { return false }

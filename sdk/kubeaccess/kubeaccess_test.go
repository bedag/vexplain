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

package kubeaccess_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"

	"github.com/bedag/vexplain/sdk/kubeaccess"
)

const (
	// wait bounds how long a test waits for what must happen, and tick is how often it looks.
	wait = 30 * time.Second
	tick = 50 * time.Millisecond
	// address is the cluster whose API server a transport stands in for.
	address = "http://cluster-a.example"
	// pods is the path that the tests watch, and watched a request of an informer for it.
	pods    = "/api/v1/pods"
	watched = pods + "?resourceVersion=7&watch=true"
	// forbidden is the message of an API server that refuses a list.
	forbidden = `pods is forbidden: User "system:serviceaccount:vexplain:hello" cannot list resource "pods"`
)

// status is the body of an API server's answer that isn't 200.
func status(code int, message string) string {
	return fmt.Sprintf(`{"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": %d, "message": %q}`,
		code, message)
}

// refuse answers with a code and the message of an API server.
func refuse(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, status(code, message))
}

// transport is a transport that answers by itself, in place of a server.
type transport func(req *http.Request) (*http.Response, error)

func (t transport) RoundTrip(req *http.Request) (*http.Response, error) { return t(req) }

// answer is the response of an API server with the code.
func answer(req *http.Request, code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Status: fmt.Sprintf("%d %s", code, http.StatusText(code)), Request: req,
		Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}

// ask sends a request as an informer does, with the client of cfg, and returns its error.
func ask(ctx context.Context, t *testing.T, cfg *rest.Config, uri string) error {
	t.Helper()
	client, err := rest.HTTPClientFor(cfg)
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.Host+uri, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// Nobody promises how client-go's informers ask. If a new version asked in a way that the check doesn't know, every
// collector would be healthy whatever it can read, and this test fails.
func TestTheCheckFollowsAnInformer(t *testing.T) {
	var granted atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !granted.Load():
			refuse(w, http.StatusForbidden, forbidden)
		case r.URL.Query().Has("watch"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"type": "BOOKMARK", "object": {"kind": "Pod", "apiVersion": "v1", "metadata": {
				"resourceVersion": "7", "annotations": {"k8s.io/initial-events-end": "true"}}}}`)
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"kind": "PodList", "apiVersion": "v1", "metadata": {"resourceVersion": "7"},
				"items": []}`)
		}
	}))
	t.Cleanup(server.Close)
	cfg := &rest.Config{Host: server.URL}
	check := kubeaccess.Check(cfg)
	require.NoError(t, check(t.Context()), "nothing is watched yet")

	client, err := dynamic.NewForConfig(cfg)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	informers := dynamicinformer.NewDynamicSharedInformerFactory(client, 0)
	informer := informers.ForResource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Informer()
	informers.Start(ctx.Done())
	t.Cleanup(func() { cancel(); informers.Shutdown() })
	require.Eventually(t, func() bool { return check(t.Context()) != nil }, wait, tick)
	require.ErrorContains(t, check(t.Context()), forbidden)

	granted.Store(true)
	require.Eventually(t, func() bool { return check(t.Context()) == nil }, wait, tick)
	require.Eventually(t, informer.HasSynced, wait, tick)
	require.NoError(t, check(t.Context()), "the watch is still open")
}

// An informer waits for up to a minute between two tries, and until then the collector holds its old state.
func TestTheCheckWaitsUntilTheInformerHasReadAgain(t *testing.T) {
	// cluster is an API server whose every answer is respond, and the check of a collector that watches it.
	cluster := func(t *testing.T, respond *transport) (*rest.Config, func() error) {
		cfg := &rest.Config{Host: address, Transport: transport(
			func(req *http.Request) (*http.Response, error) { return (*respond)(req) })}
		check := kubeaccess.Check(cfg)
		return cfg, func() error { return check(t.Context()) }
	}
	serves := transport(func(req *http.Request) (*http.Response, error) { return answer(req, http.StatusOK, "{}"), nil })
	refuses := transport(func(req *http.Request) (*http.Response, error) {
		return answer(req, http.StatusForbidden, status(http.StatusForbidden, forbidden)), nil
	})
	const waits = "the watch of " + pods + " failed (403 Forbidden) and hasn't started again yet"

	t.Run("it passes at once after the watch is asked for again", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			respond := refuses
			cfg, check := cluster(t, &respond)
			require.NoError(t, ask(t.Context(), t, cfg, watched))
			require.ErrorContains(t, check(), forbidden)

			respond = serves
			require.EqualError(t, check(), waits)
			time.Sleep(30 * time.Second)
			require.EqualError(t, check(), waits)
			require.NoError(t, ask(t.Context(), t, cfg, watched))
			require.NoError(t, check())

			// A watch ends every few minutes, and the informer asks for the next one.
			time.Sleep(10 * time.Minute)
			require.NoError(t, ask(t.Context(), t, cfg, watched))
			require.NoError(t, check())
		})
	})
	t.Run("it gives up on an informer that never asks again", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			respond := refuses
			cfg, check := cluster(t, &respond)
			require.NoError(t, ask(t.Context(), t, cfg, watched))
			respond = serves
			time.Sleep(time.Minute)
			require.EqualError(t, check(), waits)
			time.Sleep(time.Minute)
			require.NoError(t, check())
		})
	})
	t.Run("it says what the request failed with, and names no object", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			refused := errors.New("connection refused")
			respond := transport(func(*http.Request) (*http.Response, error) { return nil, refused })
			cfg, check := cluster(t, &respond)
			require.ErrorIs(t, ask(t.Context(), t, cfg, watched+"&fieldSelector=metadata.name%3Ddb-password"), refused)
			err := check()
			require.ErrorIs(t, err, refused)
			require.ErrorContains(t, err, pods)
			require.NotContains(t, err.Error(), "db-password")

			respond = serves
			require.EqualError(t, check(), "the watch of "+pods+" failed (connection refused) and hasn't started again yet")
		})
	})
	t.Run("a request that the collector canceled says nothing about its source", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			respond := transport(func(req *http.Request) (*http.Response, error) {
				<-req.Context().Done()
				return nil, req.Context().Err()
			})
			cfg, check := cluster(t, &respond)
			hangs := respond
			cancelOne := func() {
				t.Helper()
				ctx, cancel := context.WithCancel(t.Context())
				time.AfterFunc(time.Second, cancel)
				respond = hangs
				require.ErrorIs(t, ask(ctx, t, cfg, watched), context.Canceled)
			}
			cancelOne()
			respond = serves
			require.NoError(t, check())

			// So a failure before it stays one: the informer hasn't read anything since.
			respond = refuses
			require.NoError(t, ask(t.Context(), t, cfg, watched))
			cancelOne()
			respond = serves
			require.EqualError(t, check(), waits)

			// One that took too long does.
			respond = hangs
			late, cancelLate := context.WithTimeout(t.Context(), time.Second)
			defer cancelLate()
			require.ErrorIs(t, ask(late, t, cfg, watched), context.DeadlineExceeded)
			respond = serves
			require.EqualError(t, check(), "the watch of "+pods+" failed (context deadline exceeded) and hasn't started "+
				"again yet")
		})
	})
	t.Run("it reads many kinds without waiting for a limit on its requests", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			respond := serves
			cfg, check := cluster(t, &respond)
			for i := range 100 {
				require.NoError(t, ask(t.Context(), t, cfg, fmt.Sprintf("/apis/example.com/v1/kind%d?watch=true", i)))
			}
			start := time.Now()
			require.NoError(t, check())
			require.Zero(t, time.Since(start))
		})
	})
	t.Run("a kind that is served again while the check reads it stays followed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			respond := serves
			cfg, check := cluster(t, &respond)
			require.NoError(t, ask(t.Context(), t, cfg, watched))
			respond = func(req *http.Request) (*http.Response, error) {
				respond = serves
				require.NoError(t, ask(t.Context(), t, cfg, watched))
				return answer(req, http.StatusNotFound, status(http.StatusNotFound, "not found")), nil
			}
			require.NoError(t, check())
			respond = refuses
			require.ErrorContains(t, check(), forbidden)
		})
	})
	for _, code := range []int{http.StatusTooManyRequests, http.StatusInternalServerError} {
		t.Run(fmt.Sprintf("an answer with %d fails it", code), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				respond := transport(func(req *http.Request) (*http.Response, error) {
					return answer(req, code, status(code, "try again later")), nil
				})
				cfg, check := cluster(t, &respond)
				require.NoError(t, ask(t.Context(), t, cfg, watched))
				require.ErrorContains(t, check(), "try again later")
				respond = serves
				require.ErrorContains(t, check(), fmt.Sprintf("the watch of %s failed (%d ", pods, code))
			})
		})
	}
}

// held is a cluster with one pod, whose informer holds it, in a bubble of testing/synctest, and the check of the
// collector that the informer belongs to.
type held struct {
	t *testing.T
	// run is the check, pods are what the informer holds, and stop stops the informer.
	run  func(context.Context) error
	pods cache.Store
	stop func()

	mu sync.Mutex
	// pod is the cluster's pod, broken answers in place of the API server unless it is nil, and changed ends the
	// watches that are open when one of them changes.
	pod     string
	broken  transport
	changed chan struct{}
}

// hold starts the informer, and waits until it holds the pod "old".
func hold(t *testing.T) *held {
	t.Helper()
	// Their backoff sleeps until the real date in a bubble, and the informer would never ask again.
	handlers := utilruntime.ErrorHandlers
	utilruntime.ErrorHandlers = nil
	t.Cleanup(func() { utilruntime.ErrorHandlers = handlers })

	h := &held{t: t, pod: "old", changed: make(chan struct{})}
	cfg := &rest.Config{Host: address, Transport: transport(h.answer)}
	h.run = kubeaccess.Check(cfg)
	client, err := dynamic.NewForConfig(cfg)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	informers := dynamicinformer.NewDynamicSharedInformerFactory(client, 0)
	h.pods = informers.ForResource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Informer().GetStore()
	h.stop = func() { cancel(); informers.Shutdown() }
	t.Cleanup(h.stop)
	informers.Start(ctx.Done())
	time.Sleep(time.Second)
	require.Equal(t, []string{"team-a/old"}, h.pods.ListKeys())
	require.NoError(t, h.check())
	return h
}

// change replaces the cluster's pod by "new", and has broken answer in place of its API server unless that is nil.
func (h *held) change(broken transport) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pod, h.broken = "new", broken
	close(h.changed)
	h.changed = make(chan struct{})
}

// answer answers a request as the cluster's API server does.
func (h *held) answer(req *http.Request) (*http.Response, error) {
	h.mu.Lock()
	pod, broken, changed := h.pod, h.broken, h.changed
	h.mu.Unlock()
	if broken != nil {
		return broken(req)
	}
	if !req.URL.Query().Has("watch") {
		return answer(req, http.StatusOK, "{}"), nil
	}
	event := func(kind, name, annotations string) string {
		return fmt.Sprintf(`{"type": %q, "object": {"kind": "Pod", "apiVersion": "v1", "metadata": {"namespace": "team-a",
			"name": %q, "resourceVersion": "7", "annotations": {%s}}}}`, kind, name, annotations)
	}
	events := event("ADDED", pod, "")
	if req.URL.Query().Has("sendInitialEvents") {
		events += event("BOOKMARK", "", `"k8s.io/initial-events-end": "true"`)
	} else if pod != "old" {
		events += event("DELETED", "old", "")
	}
	body, server := io.Pipe()
	go func() {
		_, _ = io.WriteString(server, events)
		select {
		case <-changed:
		case <-req.Context().Done():
		}
		_ = server.Close()
	}()
	resp := answer(req, http.StatusOK, "")
	resp.Body = body
	return resp, nil
}

// check runs the check as the collector's server does.
func (h *held) check() error {
	ctx, cancel := context.WithTimeout(h.t.Context(), 5*time.Second)
	defer cancel()
	return h.run(ctx)
}

// failsUntilRead requires that no check passes until the informer holds the pod "new", and that one passes then.
func (h *held) failsUntilRead() {
	h.t.Helper()
	for start := time.Now(); h.check() != nil; time.Sleep(time.Second) {
		require.Less(h.t, time.Since(start), time.Hour, "the informer never read again")
	}
	synctest.Wait()
	require.Equal(h.t, []string{"team-a/new"}, h.pods.ListKeys(), "the check passed while the informer held old objects")
}

// A 404 can come from a proxy in front of the API server, and the informer goes on holding what it read before.
func TestA404FailsTheCheckAsLongAsTheInformerAsks(t *testing.T) {
	notFound := transport(func(req *http.Request) (*http.Response, error) {
		return answer(req, http.StatusNotFound, status(http.StatusNotFound, "the server could not find the resource")), nil
	})
	synctest.Test(t, func(t *testing.T) {
		h := hold(t)
		h.change(notFound)
		for start := time.Now(); time.Since(start) < 3*time.Minute; {
			time.Sleep(time.Second)
			require.ErrorContains(t, h.check(), "the server could not find the resource")
		}
		h.change(nil)
		h.failsUntilRead()

		// The collector stops the informer of a kind that is gone, and the check leaves the kind out. An informer asks at
		// once after a watch that ends, but not after one that ended within a second.
		time.Sleep(2 * time.Second)
		h.change(notFound)
		time.Sleep(time.Second)
		require.Error(t, h.check())
		h.stop()
		require.Error(t, h.check())
		time.Sleep(90 * time.Second)
		require.NoError(t, h.check())
	})
}

// client-go waits for as long as the answer says before it asks again.
func TestTheCheckWaitsAsLongAsRetryAfterAsks(t *testing.T) {
	// refusing answers with the code and the header.
	refusing := func(code int, retryAfter string) transport {
		return func(req *http.Request) (*http.Response, error) {
			resp := answer(req, code, status(code, "try again later"))
			resp.Header.Set("Retry-After", retryAfter)
			return resp, nil
		}
	}
	t.Run("until the informer has read again", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := hold(t)
			h.change(refusing(http.StatusServiceUnavailable, "300"))
			time.Sleep(20 * time.Second)
			h.change(nil)
			h.failsUntilRead()
		})
	})
	t.Run("and says why when its own read waits for that too", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := hold(t)
			h.change(refusing(http.StatusServiceUnavailable, "300"))
			time.Sleep(time.Second)
			require.EqualError(t, h.check(), "the watch of "+pods+" failed (503 Service Unavailable) and hasn't started "+
				"again yet")
		})
	})
	for _, c := range []struct {
		name, retryAfter string
		code             int
		// waits is how long the check waits for the informer.
		waits time.Duration
	}{
		{"429", "300", http.StatusTooManyRequests, 390 * time.Second},
		{"a code that client-go doesn't wait for", "300", http.StatusForbidden, 90 * time.Second},
		{"a date, which client-go doesn't read", "Fri, 01 Jan 2100 00:00:00 GMT", http.StatusServiceUnavailable,
			90 * time.Second},
		{"a negative number", "-300", http.StatusServiceUnavailable, 90 * time.Second},
		{"a number that isn't an int", "99999999999999999999", http.StatusServiceUnavailable, 90 * time.Second},
		{"a number whose duration overflows", "9223372037", http.StatusServiceUnavailable, 90 * time.Second},
		{"a number whose duration just fits", "9223372036", http.StatusServiceUnavailable, 1000 * time.Hour},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				respond := refusing(c.code, c.retryAfter)
				cfg := &rest.Config{Host: address, Transport: transport(
					func(req *http.Request) (*http.Response, error) { return respond(req) })}
				check := kubeaccess.Check(cfg)
				require.NoError(t, ask(t.Context(), t, cfg, watched))
				respond = func(req *http.Request) (*http.Response, error) { return answer(req, http.StatusOK, "{}"), nil }
				time.Sleep(c.waits - time.Second)
				require.ErrorContains(t, check(t.Context()), "hasn't started again yet")
				if c.waits < time.Hour {
					time.Sleep(time.Second)
					require.NoError(t, check(t.Context()))
				}
			})
		})
	}
}

func TestTheCheckReadsOneObjectOfWhatTheInformersAskFor(t *testing.T) {
	const (
		list     = "/apis/apps/v1/deployments"
		selected = "/api/v1/namespaces/team-a/pods"
		// prefix is the path of a cluster behind a proxy, which every request for the cluster has.
		prefix = "/clusters/cluster-a"
	)
	var (
		mu      sync.Mutex
		reads   []string
		refusal int
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Query().Has("limit") {
			reads = append(reads, strings.TrimPrefix(r.URL.RequestURI(), prefix))
			if accept := r.Header.Get("Accept"); accept != "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1" {
				refuse(w, http.StatusNotAcceptable, "the check accepts "+accept)
				return
			}
			if refusal != 0 {
				refuse(w, refusal, forbidden)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"kind": "PartialObjectMetadataList", "apiVersion": "meta.k8s.io/v1", "items": []}`)
	}))
	t.Cleanup(server.Close)
	answers := func(code int) {
		mu.Lock()
		defer mu.Unlock()
		refusal = code
	}
	cfg := &rest.Config{Host: server.URL + prefix}
	run := kubeaccess.Check(cfg)
	// check returns what a check read, and its error.
	check := func() ([]string, error) {
		mu.Lock()
		reads = nil
		mu.Unlock()
		err := run(t.Context())
		mu.Lock()
		defer mu.Unlock()
		return reads, err
	}

	require.NoError(t, ask(t.Context(), t, cfg, "/api/v1/namespaces/team-a/configmaps/app-config"))
	require.NoError(t, ask(t.Context(), t, cfg, list))
	read, err := check()
	require.NoError(t, err)
	require.Empty(t, read, "no informer has asked")

	app := url.Values{"labelSelector": {"app=web"}, "fieldSelector": {"spec.nodeName=node-a"}}.Encode()
	// Two informers of one path are one read, and two that select otherwise are two.
	for _, uri := range []string{
		pods + "?resourceVersion=0", watched, pods + "?resourceVersion=0",
		selected + "?resourceVersion=0&" + app, selected + "?watch=true",
	} {
		require.NoError(t, ask(t.Context(), t, cfg, uri))
	}
	all := []string{selected + "?" + "fieldSelector=spec.nodeName%3Dnode-a&labelSelector=app%3Dweb&limit=1",
		selected + "?limit=1", pods + "?limit=1"}
	for range 2 {
		read, err = check()
		require.NoError(t, err)
		require.ElementsMatch(t, all, read)
	}

	answers(http.StatusForbidden)
	for range 2 {
		read, err = check()
		require.ErrorContains(t, err, forbidden)
		require.Equal(t, all[:1], read, "the check stops at the first error, which is the same one each time")
	}
	answers(0)
	read, err = check()
	require.NoError(t, err)
	require.Len(t, read, 3)

	answers(http.StatusNotFound)
	_, err = check()
	require.NoError(t, err, "the cluster doesn't serve the kind any more")
	answers(0)
	read, err = check()
	require.NoError(t, err)
	require.Empty(t, read)
	require.NoError(t, ask(t.Context(), t, cfg, watched))
	read, err = check()
	require.NoError(t, err)
	require.Equal(t, []string{pods + "?limit=1"}, read)

	server.Close()
	_, err = check()
	require.Error(t, err)
}

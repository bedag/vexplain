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

// Command triage is vexplain's triage collector, which runs on the hub. For each subject of a kind that a playbook
// with a triage section judges, it answers the triage cases about the subject, from the hub's Assessments, so that a
// playbook's triage rule brings what the triage plane decided into the reports.
//
//	triage
//
// It takes no arguments: vexplain's deployer tells it where to listen and where its TLS files are, in environment
// variables. It reads the Playbooks and the Assessments of the cluster that it runs in, with its own service account.
// The SDK fixes what a collector declares when it starts, so it exits when the subject kinds of the playbooks with a
// triage section change, and its Deployment starts it again, declaring the new ones.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/klog/v2"

	"github.com/bedag/vexplain/collectors/triage/internal/server"
	"github.com/bedag/vexplain/sdk/collector"
	"github.com/bedag/vexplain/sdk/kubeaccess"
)

// version is the version of the collector, which GetInfo reports. The build sets it.
var version = "0.1.0"

// syncWait is how long the collector waits for its informers to list the Playbooks and the Assessments before it
// serves what it has. vexplain grants the permissions that a collector declares, which it reads from the collector, so
// on a first start the informers can't list until the collector serves.
var syncWait = 10 * time.Second

// errKindsChanged ends run when the subject kinds of the playbooks with a triage section are no longer those that the
// collector declares.
var errKindsChanged = errors.New("the subject kinds of the playbooks with a triage section changed")

func main() {
	// The context ends on SIGTERM, which is how Kubernetes stops a pod. run then stops, and returns.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// client-go logs through klog, and the SDK's server through slog: both go to slog.
	klog.SetSlogLogger(slog.Default())
	// The collector reads the cluster that it runs in, with its own service account and no kubeconfig.
	cfg, err := rest.InClusterConfig()
	if err != nil {
		slog.Error("The collector reads the cluster that it runs in, and runs in none", "error", err)
		os.Exit(1)
	}
	code := serve(ctx, cfg, collector.OptionsFromEnv())
	stop() // os.Exit doesn't run deferred calls.
	os.Exit(code)
}

// serve runs the collector on the cluster of cfg until ctx ends, and returns the exit code.
func serve(ctx context.Context, cfg *rest.Config, opts collector.Options) int {
	// The health check fails while the collector can't read the cluster. This comes before the first client of cfg.
	opts.CheckSource = kubeaccess.Check(cfg)
	client, err := dynamic.NewForConfig(cfg)
	if err != nil {
		slog.Error("The collector can't make a client of its cluster", "error", err)
		return 1
	}
	switch err := run(ctx, client, opts); {
	case errors.Is(err, errKindsChanged):
		// Nothing failed: the Deployment starts the collector again, which then declares the new kinds.
		slog.Info("The subject kinds of the playbooks with a triage section changed: the collector stops, to " +
			"declare them when it starts again")
	case err != nil:
		slog.Error("The collector failed", "error", err)
		return 1
	}
	return 0
}

// run serves the collector, on the Playbooks and the Assessments that client lists and watches, until ctx ends, and
// returns nil then, or until the subject kinds of the playbooks with a triage section change, and returns
// errKindsChanged. It returns once its informers have stopped.
func run(ctx context.Context, client dynamic.Interface, opts collector.Options) error {
	informers := dynamicinformer.NewDynamicSharedInformerFactory(client, 0)
	defer informers.Shutdown()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	playbooks := informers.ForResource(server.PlaybookResource).Informer()
	assessments := informers.ForResource(server.AssessmentResource).Informer()
	if err := assessments.AddIndexers(server.Indexers); err != nil {
		return fmt.Errorf("index the Assessments: %w", err)
	}
	informers.Start(ctx.Done())
	waiting, stopWaiting := context.WithTimeout(ctx, syncWait)
	informers.WaitForCacheSync(waiting.Done())
	stopWaiting()
	if ctx.Err() != nil {
		return nil
	}

	// Kinds read from playbooks that aren't all listed yet are a part of the kinds: a playbook that the informer adds
	// later stops the collector, which declares the rest when it starts again.
	kinds := server.Kinds(listed(playbooks.GetStore()))
	c := server.New(version, kinds, assessments)
	if _, err := assessments.AddEventHandler(c); err != nil {
		return fmt.Errorf("watch the Assessments: %w", err)
	}
	check := func(any) {
		if !slices.Equal(server.Kinds(listed(playbooks.GetStore())), kinds) {
			cancel(errKindsChanged)
		}
	}
	if _, err := playbooks.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: check, UpdateFunc: func(_, obj any) { check(obj) }, DeleteFunc: check,
	}); err != nil {
		return fmt.Errorf("watch the Playbooks: %w", err)
	}
	err := collector.Serve(ctx, c, opts)
	if errors.Is(context.Cause(ctx), errKindsChanged) {
		return errKindsChanged
	}
	return err
}

// listed returns the objects of an informer's store.
func listed(store cache.Store) []unstructured.Unstructured {
	objs := store.List()
	out := make([]unstructured.Unstructured, 0, len(objs))
	for _, obj := range objs {
		out = append(out, *obj.(*unstructured.Unstructured))
	}
	return out
}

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

package workers

import (
	"context"
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	configcontroller "github.com/bedag/vexplain/internal/controller/config"
	"github.com/bedag/vexplain/internal/controller/hub/heartbeats"
	"github.com/bedag/vexplain/internal/controller/hub/reports"
	"github.com/bedag/vexplain/internal/remote"
)

const (
	// pageSize is how many of the hub's records one list reads, by their metadata.
	pageSize = 500
	// cleanUpCap bounds the clean-up of a deleted Spoke's cluster as a whole; each of its calls has a timeout of its own.
	cleanUpCap = time.Minute
)

// cleanUp stops the set of a deleted Spoke, deletes the reports that the hub wrote into its cluster, then the cluster's
// copies and the Spoke-role heartbeats on the hub, removes Finalizer, and last forgets what the registry holds of the
// cluster. Only an error of the hub's API servers returns, so that the request is tried again: a cluster that fails
// never holds its Spoke.
func (r *Reconciler) cleanUp(ctx context.Context, spoke *configv1alpha1.Spoke) error {
	r.stop(ctx, spoke.Name)
	r.backoff.Forget(spoke.Name)
	r.deleteReports(ctx, spoke)
	if err := r.deleteCopies(ctx, spoke.Name); err != nil {
		return err
	}
	if err := heartbeats.DeleteCluster(ctx, r.Hub, r.Hub, spoke.Name, configv1alpha1.CollectorRoleSpoke); err != nil {
		return err
	}
	before := spoke.DeepCopy()
	controllerutil.RemoveFinalizer(spoke, Finalizer)
	err := r.Patch(ctx, spoke, client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{}))
	if client.IgnoreNotFound(err) != nil {
		return err
	}
	r.Registry.Forget(spoke.Name)
	return nil
}

// deleteReports deletes the reports that the hub wrote into the cluster of a deleted Spoke, once the cluster proves to
// be the one that the Spoke recorded: each call within its own timeout, so that a cluster that doesn't answer holds the
// clean-up up for one call, and all of them within cleanUpCap, so that a cluster that answers slowly can't hold it for
// ever. Every error of the cluster is logged and skipped: its labelled reports then stay for its admin.
//
// shortcut: a cluster with more reports than it deletes within cleanUpCap keeps the rest; raise the cap or delete in
// rounds of their own if a live run shows it.
func (r *Reconciler) deleteReports(ctx context.Context, spoke *configv1alpha1.Spoke) {
	ctx, cancel := context.WithTimeout(remote.Quiet(ctx), cleanUpCap)
	defer cancel()
	err := func() error {
		clients, err := r.connect(ctx, spoke)
		if err != nil {
			return err
		}
		if err := sameCluster(ctx, clients.Kube, spoke); err != nil {
			return err
		}
		return reports.DeleteManaged(ctx, bounded{clients.Cluster})
	}()
	if err != nil {
		logf.FromContext(ctx).Info("Leaving the reports in the deleted Spoke's cluster to its admin",
			"reason", r.withheld(ctx, spoke, err))
	}
}

// bounded is a cluster's client whose every list and delete runs within one call's timeout.
type bounded struct {
	client.Client
}

func (b bounded) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	_, err := configcontroller.Within(ctx, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, b.Client.List(ctx, list, opts...)
	})
	return err
}

func (b bounded) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	_, err := configcontroller.Within(ctx, func(ctx context.Context) (struct{}, error) {
		return struct{}{}, b.Client.Delete(ctx, obj, opts...)
	})
	return err
}

// deleteCopies deletes the hub's copies of the cluster's records one by one, listed by their metadata, in pages.
func (r *Reconciler) deleteCopies(ctx context.Context, cluster string) error {
	selector := labels.SelectorFromSet(labels.Set{fleetv1alpha1.LabelCluster: cluster})
	return eachCopy(ctx, r.Hub, selector, func(m metav1.PartialObjectMetadata) error {
		return deleteCopy(ctx, r.Hub, m.Name)
	})
}

// eachCopy lists the hub's records that selector selects by their metadata, in pages, and hands each to f.
func eachCopy(ctx context.Context, hub client.Reader, selector labels.Selector,
	f func(metav1.PartialObjectMetadata) error) error {
	var next string
	for {
		page := &metav1.PartialObjectMetadataList{}
		page.SetGroupVersionKind(fleetv1alpha1.SchemeGroupVersion.WithKind("HubEvidenceList"))
		if err := hub.List(ctx, page, client.MatchingLabelsSelector{Selector: selector}, client.Limit(pageSize),
			client.Continue(next)); err != nil {
			return fmt.Errorf("list the hub's records: %w", err)
		}
		for _, m := range page.Items {
			if err := f(m); err != nil {
				return err
			}
		}
		if next = page.Continue; next == "" {
			return nil
		}
	}
}

// deleteCopy deletes the hub's record named; one that is gone already is no error.
func deleteCopy(ctx context.Context, hub client.Writer, name string) error {
	err := hub.Delete(ctx, &fleetv1alpha1.HubEvidence{ObjectMeta: metav1.ObjectMeta{Name: name}})
	if client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("delete the copy %s: %w", name, err)
	}
	return nil
}

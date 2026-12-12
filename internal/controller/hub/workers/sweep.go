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
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/selection"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/controller/hub/heartbeats"
)

// sweepEvery is how often the sweep looks for the copies and heartbeats of clusters that no Spoke names.
const sweepEvery = 10 * time.Minute

// sweep deletes every record of the hub that carries a cluster label naming no Spoke in the cache, such as the copies
// that a set wrote after its Spoke's clean-up, or that the hub's own copier wrote under another name before, and the
// Spoke-role heartbeats that the hub wrote for such a cluster, as when a Spoke's finalizer was removed by hand. A Spoke
// that is being deleted still names its cluster, whose clean-up is its own. The hub's own records carry no cluster
// label, and stay, and so do its own Hub-role heartbeats, which its own writer sweeps. It looks a Spoke up right before
// it deletes, so that what a Spoke's set writes during the sweep stays: its set starts only once the cache holds it.
func (r *Reconciler) sweep(ctx context.Context) {
	labelled, err := labels.NewRequirement(fleetv1alpha1.LabelCluster, selection.Exists, nil)
	if err != nil {
		panic(err) // the label is a constant, which is a valid label key
	}
	gone := func(cluster string) (bool, error) {
		err := r.Get(ctx, client.ObjectKey{Name: cluster}, &configv1alpha1.Spoke{})
		return apierrors.IsNotFound(err), client.IgnoreNotFound(err)
	}
	err = eachCopy(ctx, r.Hub, labels.NewSelector().Add(*labelled), func(m metav1.PartialObjectMetadata) error {
		if ok, err := gone(m.Labels[fleetv1alpha1.LabelCluster]); !ok {
			return err
		}
		return deleteCopy(ctx, r.Hub, m.Name)
	})
	if err != nil {
		logf.FromContext(ctx).Error(err, "Could not sweep the copies of clusters that no Spoke names, trying again later")
	}
	if err := heartbeats.DeleteGone(ctx, r.Hub, r.Hub, configv1alpha1.CollectorRoleSpoke, gone); err != nil {
		logf.FromContext(ctx).Error(err, "Could not sweep the heartbeats of clusters that no Spoke names, trying again later")
	}
}

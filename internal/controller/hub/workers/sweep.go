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
)

// sweepEvery is how often the sweep looks for the copies of clusters that no Spoke names.
const sweepEvery = 10 * time.Minute

// sweep deletes every record of the hub that carries a cluster label naming no Spoke in the cache, such as the copies
// that a set wrote after its Spoke's clean-up, or that the hub's own copier wrote under another name before. A Spoke
// that is being deleted still names its cluster, whose clean-up is its own. The hub's own records carry no cluster
// label, and stay. It looks a Spoke up right before it deletes, so that the copies of a Spoke made during the sweep stay:
// its set starts only once the cache holds it.
func (r *Reconciler) sweep(ctx context.Context) {
	labelled, err := labels.NewRequirement(fleetv1alpha1.LabelCluster, selection.Exists, nil)
	if err != nil {
		panic(err) // the label is a constant, which is a valid label key
	}
	err = eachCopy(ctx, r.Hub, labels.NewSelector().Add(*labelled), func(m metav1.PartialObjectMetadata) error {
		cluster := m.Labels[fleetv1alpha1.LabelCluster]
		switch err := r.Get(ctx, client.ObjectKey{Name: cluster}, &configv1alpha1.Spoke{}); {
		case apierrors.IsNotFound(err):
			return deleteCopy(ctx, r.Hub, m.Name)
		default:
			return err
		}
	})
	if err != nil {
		logf.FromContext(ctx).Error(err, "Could not sweep the copies of clusters that no Spoke names, trying again later")
	}
}

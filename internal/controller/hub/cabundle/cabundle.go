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

// Package cabundle publishes the certificate of vexplain's authority in a ConfigMap of the operator's namespace: what
// a caller of the triage plane's servers trusts. A server's own Secret holds the certificate too, beside the server's
// key, which is no caller's to read. The triage plane runs beside the hub alone, so this is hub code, and its rights
// are in the hub's role, which a spoke's manager doesn't hold.
package cabundle

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// ConfigMap is the name of the ConfigMap that holds the bundle, under Key.
	ConfigMap = "vexplain-ca"
	Key       = "ca.crt"
)

// The ConfigMap is in the manager's namespace: the manager creates it, which no rule can limit to a name, and reads
// and updates that one by name.
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=create,namespace=vexplain-system
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;update,resourceNames=vexplain-ca,namespace=vexplain-system

// Publish makes the key Key of the ConfigMap in namespace the bundle, where it differs, and leaves what else the
// ConfigMap holds. reader reads the ConfigMap, without a cache, since the manager's cache holds none; c writes it.
func Publish(ctx context.Context, c client.Client, reader client.Reader, namespace string, bundle []byte) error {
	key := client.ObjectKey{Namespace: namespace, Name: ConfigMap}
	var published corev1.ConfigMap
	switch err := reader.Get(ctx, key, &published); {
	case apierrors.IsNotFound(err):
		published = corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name},
			Data:       map[string]string{Key: string(bundle)},
		}
		if err := c.Create(ctx, &published); err != nil {
			return fmt.Errorf("create the ConfigMap %s: %w", key, err)
		}
		return nil
	case err != nil:
		return fmt.Errorf("read the ConfigMap %s: %w", key, err)
	case published.Data[Key] == string(bundle):
		return nil
	}
	if published.Data == nil {
		published.Data = map[string]string{}
	}
	published.Data[Key] = string(bundle)
	if err := c.Update(ctx, &published); err != nil {
		return fmt.Errorf("update the ConfigMap %s: %w", key, err)
	}
	return nil
}

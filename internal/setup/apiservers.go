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

package setup

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	configv1alpha1 "github.com/bedag/vexplain/api/config/v1alpha1"
	"github.com/bedag/vexplain/internal/collector/certs"
)

// APIServer is an aggregated API server of vexplain: the Service in front of it, and the APIService that the
// aggregator routes its group to.
type APIServer struct{ Service, APIService string }

var (
	// SpokeAPIServer serves cluster.vexplain.bedag.ch, which every cluster runs.
	SpokeAPIServer = APIServer{Service: "vexplain-spoke-apiserver", APIService: "v1alpha1.cluster.vexplain.bedag.ch"}
	// HubAPIServer serves fleet.vexplain.bedag.ch, which the hub runs.
	HubAPIServer = APIServer{Service: "vexplain-hub-apiserver", APIService: "v1alpha1.fleet.vexplain.bedag.ch"}
)

// The manager gets and patches its two APIServices only. The Secrets of the certificates are in its namespace, where
// the Role of the authority already creates and updates them.
// +kubebuilder:rbac:groups=apiregistration.k8s.io,resources=apiservices,verbs=get;patch,resourceNames=v1alpha1.cluster.vexplain.bedag.ch;v1alpha1.fleet.vexplain.bedag.ch

// EnsureAPIServers issues each server's certificate, and sets its APIService's spec.caBundle to the authority's
// certificate where it differs. reader reads the APIServices; c patches them. An APIService that isn't installed is skipped.
//
// The APIServices are unstructured, and the patch is a merge patch of the one field, so that vexplain depends on
// no aggregator library for it.
func EnsureAPIServers(ctx context.Context, c client.Client, reader client.Reader, authority *certs.Authority,
	servers []APIServer) error {
	var errs []error
	for _, s := range servers {
		if err := ensureAPIServer(ctx, c, reader, authority, s); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.Service, err))
		}
	}
	return errors.Join(errs...)
}

func ensureAPIServer(ctx context.Context, c client.Client, reader client.Reader, authority *certs.Authority,
	s APIServer) error {
	if _, err := authority.EnsureAPIServer(ctx, s.Service); err != nil {
		return err
	}
	bundle, err := authority.CABundle(ctx)
	if err != nil {
		return err
	}
	apiService := &unstructured.Unstructured{}
	apiService.SetAPIVersion("apiregistration.k8s.io/v1")
	apiService.SetKind("APIService")
	if err := reader.Get(ctx, client.ObjectKey{Name: s.APIService}, apiService); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("read the APIService %s: %w", s.APIService, err)
	}
	have, _, _ := unstructured.NestedString(apiService.Object, "spec", "caBundle")
	if decoded, err := base64.StdEncoding.DecodeString(have); err == nil && bytes.Equal(decoded, bundle) {
		return nil
	}
	// A []byte marshals to base64, as the APIService's caBundle is.
	patch, err := json.Marshal(map[string]any{"spec": map[string]any{"caBundle": bundle}})
	if err != nil {
		return err
	}
	if err := c.Patch(ctx, apiService, client.RawPatch(types.MergePatchType, patch)); err != nil {
		return fmt.Errorf("set the caBundle of the APIService %s: %w", s.APIService, err)
	}
	return nil
}

// Serving is a Service whose serving certificate the manager issues from vexplain's authority, into the Secret
// <service>-tls.
type Serving struct{ Service string }

// TriageServing are the servers of the triage plane, which runs beside the hub: vexplain-mcp, vexplain's own runner
// and the advisories server. Each serves HTTPS alone, and its callers check its certificate.
var TriageServing = []Serving{{"vexplain-mcp"}, {"vexplain-agent"}, {"vexplain-advisories"}}

const (
	// CAConfigMap is the ConfigMap of the operator's namespace in which the manager publishes its authority's
	// certificate, under CAKey: what a caller of the triage plane's servers trusts. A server's own Secret holds the
	// certificate too, beside the server's key, which is no caller's to read.
	CAConfigMap = "vexplain-ca"
	CAKey       = "ca.crt"
)

// ServingOf returns the servers whose certificates a manager of the mode issues: the triage plane's where it runs the
// hub role, and none on a spoke.
func ServingOf(mode Mode) []Serving {
	if mode.Runs(configv1alpha1.CollectorRoleHub) {
		return TriageServing
	}
	return nil
}

// The bundle's ConfigMap is in the manager's namespace: the manager creates it, and reads and updates that one by
// name. The Secrets of the certificates are there too, where the Role of the authority already creates and updates
// them.
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=create,namespace=vexplain-system
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;update,resourceNames=vexplain-ca,namespace=vexplain-system

// EnsureServing issues each server's certificate, for the names of its Service in namespace, the authority's own, and
// publishes the authority's certificate in the ConfigMap CAConfigMap there, where it differs. reader reads the
// ConfigMap, without a cache; c writes it. Without servings it writes nothing, and creates no authority.
func EnsureServing(ctx context.Context, c client.Client, reader client.Reader, authority *certs.Authority,
	namespace string, servings []Serving) error {
	if len(servings) == 0 {
		return nil
	}
	var errs []error
	for _, s := range servings {
		if _, err := authority.EnsureAPIServer(ctx, s.Service); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.Service, err))
		}
	}
	return errors.Join(append(errs, publishCA(ctx, c, reader, authority, namespace))...)
}

// publishCA makes the key CAKey of the ConfigMap CAConfigMap the authority's certificate, and leaves what else the
// ConfigMap holds.
func publishCA(ctx context.Context, c client.Client, reader client.Reader, authority *certs.Authority,
	namespace string) error {
	bundle, err := authority.CABundle(ctx)
	if err != nil {
		return err
	}
	key := client.ObjectKey{Namespace: namespace, Name: CAConfigMap}
	var published corev1.ConfigMap
	switch err := reader.Get(ctx, key, &published); {
	case apierrors.IsNotFound(err):
		published = corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: key.Namespace, Name: key.Name},
			Data:       map[string]string{CAKey: string(bundle)},
		}
		if err := c.Create(ctx, &published); err != nil {
			return fmt.Errorf("create the ConfigMap %s: %w", key, err)
		}
		return nil
	case err != nil:
		return fmt.Errorf("read the ConfigMap %s: %w", key, err)
	case published.Data[CAKey] == string(bundle):
		return nil
	}
	if published.Data == nil {
		published.Data = map[string]string{}
	}
	published.Data[CAKey] = string(bundle)
	if err := c.Update(ctx, &published); err != nil {
		return fmt.Errorf("update the ConfigMap %s: %w", key, err)
	}
	return nil
}

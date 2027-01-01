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

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/bedag/vexplain/internal/collector/certs"
	"github.com/bedag/vexplain/internal/controller/hub/cabundle"
)

// APIServer is an aggregated API server of vexplain: the Service in front of it, and the names of its APIServices, by
// which the aggregator routes each version of its group to it.
type APIServer struct {
	Service     string
	APIServices []string
}

var (
	// SpokeAPIServer serves cluster.vexplain.bedag.ch, which every cluster runs.
	SpokeAPIServer = APIServer{Service: "vexplain-spoke-apiserver",
		APIServices: []string{"v1beta1.cluster.vexplain.bedag.ch"}}
	// HubAPIServer serves fleet.vexplain.bedag.ch, which the hub runs.
	HubAPIServer = APIServer{Service: "vexplain-hub-apiserver",
		APIServices: []string{"v1alpha1.fleet.vexplain.bedag.ch", "v1beta1.fleet.vexplain.bedag.ch"}}
)

// manager-role gets and patches the spoke's APIService alone: a spoke's manager holds no right on the hub's, which
// manager-hub names (internal/controller/hub). The Secrets of the certificates are in its namespace, where the Role of
// the authority already creates and updates them.
// +kubebuilder:rbac:groups=apiregistration.k8s.io,resources=apiservices,verbs=get;patch,resourceNames=v1beta1.cluster.vexplain.bedag.ch

// EnsureAPIServers issues each server's certificate, and sets spec.caBundle of each of its APIServices to the
// authority's certificate where it differs. reader reads the APIServices; c patches them. An APIService that isn't
// installed is skipped, and one that fails keeps no other from its bundle.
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
	var errs []error
	for _, name := range s.APIServices {
		errs = append(errs, ensureCABundle(ctx, c, reader, name, bundle))
	}
	return errors.Join(errs...)
}

// ensureCABundle sets the caBundle of the APIService called name where it differs from bundle. One that isn't installed
// is skipped.
func ensureCABundle(ctx context.Context, c client.Client, reader client.Reader, name string, bundle []byte) error {
	apiService := &unstructured.Unstructured{}
	apiService.SetAPIVersion("apiregistration.k8s.io/v1")
	apiService.SetKind("APIService")
	if err := reader.Get(ctx, client.ObjectKey{Name: name}, apiService); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("read the APIService %s: %w", name, err)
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
		return fmt.Errorf("set the caBundle of the APIService %s: %w", name, err)
	}
	return nil
}

// Serving is a Service whose serving certificate the manager issues from vexplain's authority, into the Secret
// <service>-tls.
type Serving struct{ Service string }

// TriageServing are the servers of the triage plane, which runs beside the hub: vexplain-mcp, vexplain's own runner
// and the advisories server. Each serves HTTPS alone, and its callers check its certificate.
var TriageServing = []Serving{{"vexplain-mcp"}, {"vexplain-agent"}, {"vexplain-advisories"}}

// APIServersOf returns the API server whose APIServices a manager of the mode sets the bundle of: each sets its own
// and no other, since each has an authority of its own.
func APIServersOf(m Mode) []APIServer {
	if m == ModeHub {
		return []APIServer{HubAPIServer}
	}
	return []APIServer{SpokeAPIServer}
}

// ServingOf returns the servers whose certificates a manager of the mode issues: the triage plane's where it runs the
// hub and is told their namespace, and none on a spoke or beside a hub without the agent.
func ServingOf(mode Mode, triageNamespace string) []Serving {
	if mode == ModeHub && triageNamespace != "" {
		return TriageServing
	}
	return nil
}

// EnsureServing issues each server's certificate, for the names of its Service in namespace, the servers', and
// publishes the authority's certificate there for the servers' callers (cabundle.Publish). reader reads the bundle's
// ConfigMap, without a cache; c writes it. Without servings it writes nothing, and creates no authority. Its rights
// on the certificates and the ConfigMap come from the role manager-triage, which only the hub's manager holds.
func EnsureServing(ctx context.Context, c client.Client, reader client.Reader, authority *certs.Authority,
	namespace string, servings []Serving) error {
	if len(servings) == 0 {
		return nil
	}
	var errs []error
	for _, s := range servings {
		if _, err := authority.EnsureServerIn(ctx, namespace, s.Service); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.Service, err))
		}
	}
	bundle, err := authority.CABundle(ctx)
	if err == nil {
		err = cabundle.Publish(ctx, c, reader, namespace, bundle)
	}
	return errors.Join(append(errs, err)...)
}

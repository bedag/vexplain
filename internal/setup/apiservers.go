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

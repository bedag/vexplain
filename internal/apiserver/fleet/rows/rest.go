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

package rows

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metainternalversion "k8s.io/apimachinery/pkg/apis/meta/internalversion"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/apiserver/pkg/warning"
	"k8s.io/utils/ptr"

	fleetv1alpha1 "github.com/bedag/vexplain/api/fleet/v1alpha1"
	"github.com/bedag/vexplain/internal/apiserver/registry"
)

// resource is EvidenceRow's resource.
var resource = schema.GroupResource{Group: fleetv1alpha1.SchemeGroupVersion.Group, Resource: "evidencerows"}

// storage serves EvidenceRow with get and list alone: nobody writes a row.
type storage struct {
	rows       *Rows
	authorizer authorizer.Authorizer
}

var (
	_ rest.Getter               = (*storage)(nil)
	_ rest.Lister               = (*storage)(nil)
	_ rest.Scoper               = (*storage)(nil)
	_ rest.ShortNamesProvider   = (*storage)(nil)
	_ rest.SingularNameProvider = (*storage)(nil)
)

func (*storage) New() runtime.Object { return &fleetv1alpha1.EvidenceRow{} }

func (*storage) NewList() runtime.Object { return &fleetv1alpha1.EvidenceRowList{} }

func (*storage) Destroy() {}

func (*storage) NamespaceScoped() bool { return false }

func (*storage) GetSingularName() string { return "evidencerow" }

func (*storage) ShortNames() []string { return []string{"er"} }

// Get returns the row of the type name, with its summary.
func (s *storage) Get(ctx context.Context, name string, _ *metav1.GetOptions) (runtime.Object, error) {
	if may, err := s.may(ctx, name); err != nil || !may {
		return nil, cmp.Or(err, forbidden(name))
	}
	tx, err := s.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, ok := s.rows.decl.of(name); !ok {
		return nil, apierrors.NewNotFound(resource, name)
	}
	return s.row(ctx, tx, name, time.Now())
}

// List returns the overview: the row of each type that the caller may get. The rows have no labels, and are chosen by
// no field so far.
func (s *storage) List(ctx context.Context, options *metainternalversion.ListOptions) (runtime.Object, error) {
	if options != nil && options.LabelSelector != nil && !options.LabelSelector.Empty() {
		return nil, apierrors.NewBadRequest("evidence rows have no labels to choose them by")
	}
	if options != nil && options.FieldSelector != nil && !options.FieldSelector.Empty() {
		return nil, apierrors.NewBadRequest(fmt.Sprintf("evidence rows can't be chosen by %q", options.FieldSelector))
	}
	tx, err := s.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	list := &fleetv1alpha1.EvidenceRowList{Items: []fleetv1alpha1.EvidenceRow{}}
	now := time.Now()
	for _, t := range s.rows.decl.types() {
		may, err := s.may(ctx, t)
		if err != nil {
			return nil, err
		}
		if !may {
			continue
		}
		row, err := s.row(ctx, tx, t, now)
		if err != nil {
			return nil, err
		}
		list.Items = append(list.Items, *row)
	}
	if len(list.Items) == 0 {
		if may, err := s.may(ctx, ""); err != nil {
			return nil, err
		} else if may {
			return list, nil
		}
		warning.AddWarning(ctx, "", "the hub knows no evidence type that you may read: "+
			"the right to a type is get on evidencerows/<type>")
	}
	return list, nil
}

// row returns the row of evidenceType, as tx holds it at now.
func (s *storage) row(ctx context.Context, tx *sql.Tx, evidenceType string, now time.Time) (*fleetv1alpha1.EvidenceRow,
	error) {
	r, err := reached(ctx, tx, choice{evidenceType: evidenceType}, s.rows.decl, now)
	if err != nil {
		return nil, s.rows.follower.failed(err)
	}
	return &fleetv1alpha1.EvidenceRow{ObjectMeta: metav1.ObjectMeta{Name: evidenceType}, Type: evidenceType,
		Summary: &r.summary}, nil
}

// snapshot waits for the rows, unless as many lists wait as may, and returns a snapshot of them. The caller rolls it
// back before it answers.
func (s *storage) snapshot(ctx context.Context) (*sql.Tx, error) {
	if s.rows.waiting != nil {
		select {
		case s.rows.waiting <- struct{}{}:
			defer func() { <-s.rows.waiting }()
		default:
			return nil, apierrors.NewTooManyRequests("as many lists wait for the rows as may", 1)
		}
	}
	return s.rows.follower.wait(ctx)
}

// may says whether the caller may get the row of evidenceType, "" for every type. An error of the authorizer without
// an allow is an internal error, as the handler chain answers it, so that an outage never reads as a refusal.
func (s *storage) may(ctx context.Context, evidenceType string) (bool, error) {
	if s.authorizer == nil {
		return true, nil
	}
	user, _ := genericapirequest.UserFrom(ctx) // as the handler chain asks, also for a request without a user
	decision, _, err := s.authorizer.Authorize(ctx, authorizer.AttributesRecord{User: user, Verb: "get",
		APIGroup: resource.Group, APIVersion: fleetv1alpha1.SchemeGroupVersion.Version, Resource: resource.Resource,
		Name: evidenceType, ResourceRequest: true})
	if decision != authorizer.DecisionAllow && err != nil {
		return false, apierrors.NewInternalError(err)
	}
	return decision == authorizer.DecisionAllow, nil
}

// forbidden is the refusal of a type, whether it exists or not.
func forbidden(evidenceType string) error {
	return apierrors.NewForbidden(resource, evidenceType,
		fmt.Errorf("reading a type takes get on evidencerows/%s", evidenceType))
}

// table is kubectl's table of the rows of types.
var table = registry.NewTableConvertor([]registry.Column{
	{Definition: count("Subjects", "The subjects that the type could be about."),
		Cell: func(obj runtime.Object, _ time.Time) any {
			s := summaryOf(obj)
			return ptr.Deref(s.Current, 0) + ptr.Deref(s.Partial, 0) + ptr.Deref(s.Stale, 0) + ptr.Deref(s.Missing, 0)
		}},
	{Definition: count("Current", "The subjects whose records are all current."),
		Cell: func(obj runtime.Object, _ time.Time) any { return ptr.Deref(summaryOf(obj).Current, 0) }},
	{Definition: count("Partial", "The subjects whose worst record is partial."),
		Cell: func(obj runtime.Object, _ time.Time) any { return ptr.Deref(summaryOf(obj).Partial, 0) }},
	{Definition: count("Stale", "The subjects whose worst record is stale."),
		Cell: func(obj runtime.Object, _ time.Time) any { return ptr.Deref(summaryOf(obj).Stale, 0) }},
	{Definition: registry.StringColumn("Missing", "The subjects without a record; - where nothing can be missing."),
		Cell: func(obj runtime.Object, _ time.Time) any {
			if m := summaryOf(obj).Missing; m != nil {
				return strconv.Itoa(int(*m))
			}
			return "-"
		}},
})

func (*storage) ConvertToTable(ctx context.Context, object, options runtime.Object) (*metav1.Table, error) {
	return table.ConvertToTable(ctx, object, options)
}

// count describes a column of numbers.
func count(name, description string) metav1.TableColumnDefinition {
	return metav1.TableColumnDefinition{Name: name, Type: "integer", Description: description}
}

// summaryOf returns the summary of the row obj; an empty one where it has none.
func summaryOf(obj runtime.Object) fleetv1alpha1.EvidenceRowSummary {
	return ptr.Deref(obj.(*fleetv1alpha1.EvidenceRow).Summary, fleetv1alpha1.EvidenceRowSummary{})
}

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

package sqlstore

import (
	"context"
	"database/sql"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/bedag/vexplain/internal/apiserver/store"
)

// SetCommit makes s commit a write's transaction with commit, so that a test can fail around the commit.
func (s *Store) SetCommit(commit func(tx *sql.Tx) error) {
	s.commit = commit
}

// SetListed makes s call listed with the key of each row that List reads, so that a test can tell which rows a list
// reads.
func (s *Store) SetListed(listed func(store.Key)) {
	s.listed = listed
}

// Drives returns the key of the label whose rows drive a list of resource by selector, or "" when the list reads the
// objects in their order.
func (s *Store) Drives(ctx context.Context, resource schema.GroupResource, selector labels.Selector) (string, error) {
	drive, _, err := s.requirements(ctx, resource.String(), selector)
	if drive == nil {
		return "", err
	}
	return drive.Key(), err
}

// DB returns the database of s, so that a test can change how it answers.
func (s *Store) DB() *sql.DB {
	return s.db
}

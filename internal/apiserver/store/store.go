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

// Package store holds the contract between the API servers and their storage. It sits beneath the storage interface
// of k8s.io/apiserver, which an adapter builds on it, and it knows nothing of the API types: a store keeps each object
// as bytes with labels, and a version that rises with every write. Package storetest holds the suite that every store
// passes; Memory is the store that keeps everything in memory.
package store

import (
	"context"
	"errors"

	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
)

// The errors of a store. A store may wrap them, so a caller finds them with errors.Is.
var (
	// ErrNotFound means that no object has the key.
	ErrNotFound = errors.New("not found")
	// ErrAlreadyExists means that an object has the key already.
	ErrAlreadyExists = errors.New("already exists")
	// ErrConflict means that the stored object has another version than the write expected.
	ErrConflict = errors.New("the stored object has another version")
	// ErrExpired means that the store can't serve a continue token or a watch's version, so that the caller lists
	// anew.
	ErrExpired = errors.New("expired")
)

// Key names an object.
type Key struct {
	Resource  schema.GroupResource
	Namespace string // empty for a cluster-scoped object
	Name      string
}

// Object is what a store holds of one object: Data is its encoded form, which a store never reads, and Labels its
// labels, which a selector reads. A store keeps copies, and what it returns is the caller's.
type Object struct {
	Key
	Labels          map[string]string
	Data            []byte
	ResourceVersion uint64 // the version of its last write; the store sets it
}

// ListOptions say which objects of a resource a list returns, and how many at a time.
type ListOptions struct {
	Namespace string          // empty: every namespace
	Selector  labels.Selector // nil: everything
	Limit     int64           // 0: no limit
	Continue  string          // a token from the page before, of a list with the same options
}

// ListResult is a page of a list.
type ListResult struct {
	Objects         []Object // sorted by namespace, then name
	ResourceVersion uint64   // the store's version at the first page
	Continue        string   // empty once nothing is left
}

// WatchOptions say which changes of a resource a watch sends, and from which version.
type WatchOptions struct {
	Namespace       string
	Selector        labels.Selector
	ResourceVersion uint64 // 0: from now; else every change after it
}

// Event is a change that a watch sends.
type Event struct {
	Type   watch.EventType // watch.Added, watch.Modified or watch.Deleted
	Object Object          // Deleted: the object as it was, with the version of its deletion
}

// Store keeps the objects of an API server.
//
// Every write, of any resource, raises the store's version. The step may be larger than one, as a SQL sequence may
// skip numbers. The version is above 0 before the first write as well: a watch takes 0 to mean "from now", and a
// watch from the version of a list of the empty store must see the first write.
//
// Versions become visible in their order: no write commits at a version below one that a reader has seen already,
// and a list's version is no newer than the objects it read, so that every write up to it shows in the list, and a
// watch from it misses nothing. A SQL store that takes versions with a plain nextval in concurrent transactions
// breaks the first, and one that reads the version in a statement of its own, under READ COMMITTED, breaks the
// second.
//
// Create and Update return the object as stored, with its new version, and Delete returns it as it was, with the
// version of its deletion. Get, Update and Delete of a missing object are ErrNotFound, whatever the version they
// expect.
//
// A continue token carries the version of the first page, and the pages after it show objects as they are when they
// are read. A watch from the list's version therefore sees every change since the first page, of which the later
// pages may show some already. A continue token that the store didn't give, or can't read, is ErrExpired, so that
// the caller lists anew; so is one with a version that the store hasn't reached, as after the store was wiped.
//
// Watch sends the changes in the order of their versions, until ctx ends, and then closes its channel. A watch from a
// version older than the store keeps is ErrExpired, and so is one from a version that the store hasn't reached. With
// a selector, a change that moves an object out of the selection arrives as Deleted, with its last matching state at
// the change's version; one that moves it in arrives as Added. Writes never wait for a watcher: one that falls more
// than its buffer behind is closed, and its caller watches again.
type Store interface {
	Get(ctx context.Context, key Key) (Object, error)
	List(ctx context.Context, resource schema.GroupResource, opts ListOptions) (ListResult, error)
	Create(ctx context.Context, obj Object) (Object, error)                      // ErrAlreadyExists
	Update(ctx context.Context, obj Object) (Object, error)                      // obj.ResourceVersion 0: unconditional; else ErrConflict unless it is the stored one
	Delete(ctx context.Context, key Key, resourceVersion uint64) (Object, error) // the same precondition
	Watch(ctx context.Context, resource schema.GroupResource, opts WatchOptions) (<-chan Event, error)
}

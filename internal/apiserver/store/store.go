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
// passes; Memory is the store that keeps everything in memory, and Feed what a store keeps for its watches.
package store

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"strings"
	"time"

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
// labels, which a selector reads. A store keeps copies, and what Get, List and the writes return is the caller's; the
// objects of a watch's events are shared, and nobody changes them.
type Object struct {
	Key
	Labels          map[string]string
	Data            []byte
	ResourceVersion uint64 // the version of its last write; the store sets it
}

// clone returns a copy of o that shares nothing with it.
func (o Object) clone() Object {
	o.Labels = maps.Clone(o.Labels)
	o.Data = bytes.Clone(o.Data)
	return o
}

// ListOptions say which objects of a resource a list returns, and how many at a time.
type ListOptions struct {
	Namespace string          // empty: every namespace
	Selector  labels.Selector // nil: everything
	Limit     int64           // 0: no limit
	MaxBytes  int64           // the most bytes of Data that a page holds, as Full says; 0: no bound
	Continue  string          // a token from the page before, of a list with the same options
}

// Full says whether a page that holds n objects, with size bytes of Data, ends before an object of next bytes, by
// MaxBytes. A page takes its first object however large it is, so that a list makes progress.
func (o ListOptions) Full(n int, size, next int64) bool {
	return o.MaxBytes > 0 && n > 0 && size+next > o.MaxBytes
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

// Options size what a store keeps for its watches.
type Options struct {
	History      int   // how many of the last changes a watch can start from; at least 1
	HistoryBytes int64 // the most bytes of Data that those changes hold, before and after each; 0: no bound. The newest change always stays
	Buffer       int   // how many events a watch holds beyond those it replays at its start; at least 1
	BufferBytes  int64 // the most bytes of Data, of Object and Previous, that those events hold, a deletion's object once; 0: no bound. A watch that holds none takes one of any size
}

// Event is a change that a watch sends.
type Event struct {
	Type     watch.EventType // watch.Added, watch.Modified or watch.Deleted
	Object   Object          // Deleted: the object as it was, with the version of its deletion
	Previous *Object         // Modified and Deleted: the object before the change, at the version of its last write; nil for Added
}

// Store keeps the objects of an API server.
//
// Every write, of any resource, raises the store's version. The step may be larger than one, since a store takes its
// versions from NextVersion, which follows the clock. Versions only grow, across stores too: a store starts at
// NextVersion of the highest version that its data ever handed out, or of 0, so that it starts above every version of
// the same data before a restart and, as far as the clock allows, of data that was wiped since. A watch from a version
// below its start, and a continue token at one, are ErrExpired, as those above its current version are: they belong to
// an earlier store, or to the same data before a restart. The version is above 0 before the first write as well: a
// watch takes 0 to mean "from now", and a watch from the version of a list of the empty store must see the first write.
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
// A page ends, with a continue token, at its limit, or where the next object would take its Data past MaxBytes, as
// Full says. A continue token carries the version of the first page, and the pages after it show objects as they are
// when they are read. A watch from the list's version therefore sees every change since the first page, of which the
// later pages may show some already. A continue token that the store didn't give, or can't read, is ErrExpired, so
// that the caller lists anew; so is one with a version below the store's start, or above its current version.
//
// Watch sends the changes in the order of their versions, until ctx ends, and then closes its channel. A Modified or
// Deleted event carries the object before the change as Previous. With a selector, a change that moves an object out
// of the selection arrives as Deleted, with its last matching state at the change's version; one that moves it in
// arrives as Added, with no Previous. A watch from a version replays the changes after it from the store's history:
// its last History changes, fewer when their Data passes HistoryBytes, keeping the newest, as the store's Options say.
// A watch from a version older than the history is ErrExpired, and so is one from a version that the store hasn't
// reached. Writes never wait for a watcher: beyond what it replays, a watch's channel holds Buffer events, and as many
// bytes of their Data as BufferBytes allows, or one event of any size; a watch that falls further behind is closed, so
// that its caller watches again. The objects of an event are shared with the store's history and its other watches, so
// that a write costs one copy of its data however many watch it: the caller reads them and never changes them.
type Store interface {
	Get(ctx context.Context, key Key) (Object, error)
	List(ctx context.Context, resource schema.GroupResource, opts ListOptions) (ListResult, error)
	Create(ctx context.Context, obj Object) (Object, error)                      // ErrAlreadyExists
	Update(ctx context.Context, obj Object) (Object, error)                      // obj.ResourceVersion 0: unconditional; else ErrConflict unless it is the stored one
	Delete(ctx context.Context, key Key, resourceVersion uint64) (Object, error) // the same precondition
	Watch(ctx context.Context, resource schema.GroupResource, opts WatchOptions) (<-chan Event, error)
	// CurrentVersion returns the store's version: every write at or below it has committed, and is already in the
	// channel of every watch that was open when it was written, unless the store has closed that watch. A bookmark at
	// it, sent after what a watch's channel already holds, therefore passes no event. A store with a Feed returns the
	// Feed's version: a version read from the store's data can run ahead of the watches between a commit and its
	// publish.
	CurrentVersion(ctx context.Context) (uint64, error)
}

// NextVersion returns the version of the write after previous, at now: previous+1, or now in microseconds since the
// epoch when that is larger. A time before the epoch counts as 0. Versions that follow the clock keep growing across
// a wipe of a store's data, unless the clock has stepped back since, or the store wrote faster than once a microsecond
// until just before, which takes its versions ahead of the clock.
func NextVersion(previous uint64, now time.Time) uint64 {
	return max(previous+1, uint64(max(now.UnixMicro(), 0)))
}

// Match says whether obj is in the selection of a list or a watch: in namespace, unless that is empty, with labels
// that selector matches, unless that is nil. Whether obj is of the list's or the watch's resource is the caller's to
// check.
func Match(obj Object, namespace string, selector labels.Selector) bool {
	return (namespace == "" || obj.Namespace == namespace) &&
		(selector == nil || selector.Matches(labels.Set(obj.Labels)))
}

// Compare orders keys as a list returns them: by namespace, then name, each as bytes.
func Compare(a, b Key) int {
	return cmp.Or(cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
}

// continuation is what a continue token holds: the version of the first page, and the last key of the page before, as
// "namespace/name". A namespace has no slash, so the first slash ends it.
type continuation struct {
	V uint64 `json:"v"`
	K string `json:"k"`
}

// ContinueToken returns the continue token of a list at version whose page ended with last.
func ContinueToken(version uint64, last Key) string {
	b, _ := json.Marshal(continuation{V: version, K: last.Namespace + "/" + last.Name}) // a number and a string always marshal
	return base64.RawURLEncoding.EncodeToString(b)
}

// ParseContinueToken returns the version and the last key of a continue token, and whether the token holds both. The
// key has no resource: it is the list's.
func ParseContinueToken(token string) (version uint64, last Key, ok bool) {
	var c continuation
	b, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || json.Unmarshal(b, &c) != nil {
		return 0, Key{}, false
	}
	namespace, name, found := strings.Cut(c.K, "/")
	return c.V, Key{Namespace: namespace, Name: name}, found && c.V != 0 && name != ""
}

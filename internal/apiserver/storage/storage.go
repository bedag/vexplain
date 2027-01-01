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

// Package storage adapts a store.Store to the storage interface of k8s.io/apiserver, on which the generic registry
// runs. There is no watch cache in between: each read goes to the store, and each watch is one of the store's.
package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/registry/generic"
	apistorage "k8s.io/apiserver/pkg/storage"
	"k8s.io/apiserver/pkg/storage/storagebackend"
	"k8s.io/apiserver/pkg/storage/storagebackend/factory"
	"k8s.io/client-go/tools/cache"

	"github.com/bedag/vexplain/internal/apiserver/store"
)

// versioner writes a store's version into an object as a decimal string, and reads it back.
var versioner = apistorage.APIObjectVersioner{}

// bookmarkInterval is how often a watch that allows bookmarks gets one.
var bookmarkInterval = time.Minute

// errTTL refuses a time to live: a store keeps every object until it is deleted, and no strategy sets one.
var errTTL = errors.New("the store keeps objects until they are deleted: a time to live must be 0")

// Storage is the storage of one resource in a store.Store.
type Storage struct {
	store          store.Store
	resource       schema.GroupResource
	prefix         string
	codec          runtime.Codec
	maxObjectBytes int64
	maxListBytes   int64
	newFunc        func() runtime.Object
}

var _ apistorage.Interface = (*Storage)(nil)

// New returns the storage of one resource in s, under the registry's prefix, encoded with codec. It stores no object
// whose encoding takes more than maxObjectBytes, unless that is 0. A page of a list, or of a watch's state, holds the
// Data of at most maxListBytes, beside an object that is larger alone, and so does the answer to a list: a list without
// a limit is answered whole only when it fits in one page. The server holds an answer's objects whole while it encodes
// them, whatever the client asked to see of them, and serves as many lists at once as the install lets it read. newFunc
// returns an empty object of the resource. The registry hands a newListFunc too, which the storage doesn't need: a
// list's caller passes the list.
func New(s store.Store, resource schema.GroupResource, prefix string, codec runtime.Codec,
	maxObjectBytes, maxListBytes int64, newFunc, _ func() runtime.Object) *Storage {
	return &Storage{store: s, resource: resource, prefix: prefix, codec: codec, maxObjectBytes: maxObjectBytes,
		maxListBytes: maxListBytes, newFunc: newFunc}
}

// Versioner implements storage.Interface.
func (s *Storage) Versioner() apistorage.Versioner {
	return versioner
}

// Create implements storage.Interface.
func (s *Storage) Create(ctx context.Context, key string, obj, out runtime.Object, ttl uint64) error {
	k, err := s.key(key, false)
	if err != nil {
		return err
	}
	if ttl != 0 {
		return errTTL
	}
	if v, err := versioner.ObjectResourceVersion(obj); err == nil && v != 0 {
		return apistorage.ErrResourceVersionSetOnCreate
	}
	o, err := s.encode(k, obj)
	if err != nil {
		return err
	}
	if err := s.fits(o); err != nil {
		return err
	}
	created, err := s.store.Create(ctx, o)
	if err != nil {
		return storeError(key, err)
	}
	if out == nil {
		return nil
	}
	return s.decode(created, out)
}

// Delete implements storage.Interface. It reads the object each time, and treats cachedExistingObject as no more
// than the registry's guess. With ExpectTransformOrDecodeError, it deletes only an object that doesn't decode, which
// the preconditions and the validation then see as nil.
func (s *Storage) Delete(ctx context.Context, key string, out runtime.Object, preconditions *apistorage.Preconditions,
	validateDeletion apistorage.ValidateObjectFunc, _ runtime.Object, opts apistorage.DeleteOptions) error {
	k, err := s.key(key, false)
	if err != nil {
		return err
	}
	for {
		o, err := s.store.Get(ctx, k)
		if err != nil {
			return storeError(key, err)
		}
		current, err := s.object(o)
		switch {
		case opts.ExpectTransformOrDecodeError && err == nil:
			return apistorage.NewInvalidObjError(key, "unsafe deletion is not allowed because the object is decodable from storage")
		case opts.ExpectTransformOrDecodeError:
			current = nil
		case err != nil:
			return err
		}
		if err := preconditions.Check(key, current); err != nil {
			return err
		}
		if err := validateDeletion(ctx, current); err != nil {
			return err
		}
		deleted, err := s.store.Delete(ctx, k, o.ResourceVersion)
		switch {
		case errors.Is(err, store.ErrConflict):
			continue // another write came between the read and the deletion
		case err != nil:
			return storeError(key, err)
		case opts.ExpectTransformOrDecodeError:
			return nil
		}
		return s.decode(deleted, out)
	}
}

// Watch implements storage.Interface.
//
// A watch at resource version "" or "0" starts with the state, unless SendInitialEvents is false, and so does one
// with SendInitialEvents true at any version: an Added event for each object, read from a list page by page, and
// then, with SendInitialEvents true and AllowWatchBookmarks, a bookmark at the list's version that marks the end of
// the state. Its changes come from the list's version, the first page's. An object that a page shows at a version
// above the list's, written while the state was read, stays out of the state: the changes after the list's version
// send it, in their order, after the bookmark, so the first of them can be a Modified event of an object that the state
// didn't send. client-go's informers take an update of an object they don't hold as an add. A state complete at one
// version would need reads at a snapshot, which the store doesn't offer. A watch without the state sends the changes
// after its version, or from now at version 0.
//
// A watch that allows bookmarks gets one every bookmarkInterval. Once a watch has its resource version, a failure is
// an event of type Error that ends it, as the etcd storage of k8s.io/apiserver sends.
func (s *Storage) Watch(ctx context.Context, key string, opts apistorage.ListOptions) (watch.Interface, error) {
	k, err := s.key(key, opts.Recursive)
	if err != nil {
		return nil, err
	}
	rv, err := versioner.ParseResourceVersion(opts.ResourceVersion)
	if err != nil {
		return nil, err
	}
	w := &watcher{s: s, key: k, predicate: opts.Predicate, result: make(chan watch.Event)}
	w.proxy = watch.NewProxyWatcher(w.result)
	w.ctx, w.cancel = context.WithCancel(ctx)
	if opts.Predicate.AllowWatchBookmarks {
		w.interval = bookmarkInterval
	}
	// The state, or the store's watch, is taken before Watch returns: a write after it is a change that the watch
	// sends.
	if (opts.SendInitialEvents == nil && rv == 0) || (opts.SendInitialEvents != nil && *opts.SendInitialEvents) {
		w.state, w.last, w.next, err = s.read(ctx, key, k, opts.Recursive, opts.Predicate)
		if err == nil {
			err = checkVersion(rv, false, w.last)
		}
		w.endBookmark = opts.SendInitialEvents != nil && opts.Predicate.AllowWatchBookmarks
	} else {
		w.events, err = s.store.Watch(w.ctx, s.resource, store.WatchOptions{
			Namespace: k.Namespace, Selector: opts.Predicate.Label, ResourceVersion: rv,
		})
		w.last = rv
	}
	if err != nil {
		w.cancel()
		return errorWatch(storeError(key, err)), nil
	}
	go w.run()
	return w.proxy, nil
}

// Get implements storage.Interface.
func (s *Storage) Get(ctx context.Context, key string, opts apistorage.GetOptions, out runtime.Object) error {
	k, err := s.key(key, false)
	if err != nil {
		return err
	}
	rv, err := parseVersion(opts.ResourceVersion)
	if err != nil {
		return err
	}
	if rv != 0 {
		current, err := s.store.CurrentVersion(ctx)
		if err != nil {
			return err
		}
		if err := checkVersion(rv, false, current); err != nil {
			return err
		}
	}
	o, err := s.store.Get(ctx, k)
	if errors.Is(err, store.ErrNotFound) && opts.IgnoreNotFound {
		return runtime.SetZeroValue(out)
	}
	if err != nil {
		return storeError(key, err)
	}
	return s.decode(o, out)
}

// GetList implements storage.Interface. A page holds the objects of the store's page that the predicate selects,
// which may be fewer than its limit, none even, with a continue token for the rest; the store's page ends at the
// limit or at maxListBytes. A list without a limit is the store's page whole, and an error when the page doesn't hold
// all, since its client reads no continue token.
func (s *Storage) GetList(ctx context.Context, key string, opts apistorage.ListOptions, listObj runtime.Object) error {
	k, err := s.key(key, opts.Recursive)
	if err != nil {
		return err
	}
	if opts.Predicate.Continue != "" && opts.ResourceVersion != "" && opts.ResourceVersion != "0" {
		return apierrors.NewBadRequest("specifying resource version is not allowed when using continue")
	}
	rv, err := parseVersion(opts.ResourceVersion)
	if err != nil {
		return err
	}
	// A page at a version, with no match given, is a list at exactly that version, as the API defines it.
	exact := opts.ResourceVersionMatch == metav1.ResourceVersionMatchExact ||
		(opts.ResourceVersionMatch == "" && opts.Recursive && opts.Predicate.Limit > 0 && rv > 0)
	objs, version, next, err := s.read(ctx, key, k, opts.Recursive, opts.Predicate)
	if err != nil {
		return err
	}
	if err := checkVersion(rv, exact, version); err != nil {
		return err
	}
	if next != "" && opts.Predicate.Limit <= 0 {
		return tooLarge(s.resource, s.maxListBytes)
	}
	var items []runtime.Object
	for i, o := range objs {
		objs[i] = store.Object{} // lets go of its data once decoded
		obj, err := s.object(o)
		if err != nil {
			return err
		}
		if matches(opts.Predicate, obj) {
			items = append(items, obj)
		}
	}
	if err := meta.SetList(listObj, items); err != nil {
		return err
	}
	if err := versioner.UpdateList(listObj, version, next, nil); err != nil {
		return err
	}
	opts.Predicate.SetShardInfoOnList(listObj)
	return nil
}

// tooLarge refuses a list without a limit that one page doesn't hold, with 410, naming the bound. That status has a
// client-go informer list again from the newest version, in pages, where any other status would have it repeat the
// same list.
func tooLarge(resource schema.GroupResource, bound int64) error {
	size := fmt.Sprintf("%d bytes", bound)
	if bound%(1<<20) == 0 {
		size = fmt.Sprintf("%d MiB", bound>>20)
	}
	return apierrors.NewResourceExpired(fmt.Sprintf("the list of %s is more than one answer holds, %s: ask for "+
		"pages with limit, as kubectl does by itself, or choose fewer with a label selector", resource, size))
}

// GuaranteedUpdate implements storage.Interface: it compares and swaps, until no other write comes between its read
// and its write. It reads the object each time, and treats cachedExistingObject as no more than the registry's
// guess. An update whose encoding is the stored one writes nothing, so that the version stays and no event is sent.
func (s *Storage) GuaranteedUpdate(ctx context.Context, key string, destination runtime.Object, ignoreNotFound bool,
	preconditions *apistorage.Preconditions, tryUpdate apistorage.UpdateFunc, _ runtime.Object) error {
	k, err := s.key(key, false)
	if err != nil {
		return err
	}
	for {
		o, err := s.store.Get(ctx, k)
		missing := errors.Is(err, store.ErrNotFound)
		if err != nil && (!missing || !ignoreNotFound) {
			return storeError(key, err)
		}
		current := s.newFunc() // a missing object is an empty one, at version 0
		if !missing {
			if current, err = s.object(o); err != nil {
				return err
			}
		}
		if err := preconditions.Check(key, current); err != nil {
			return err
		}
		updated, ttl, err := tryUpdate(current, apistorage.ResponseMeta{ResourceVersion: o.ResourceVersion})
		if err != nil {
			return err
		}
		if ttl != nil && *ttl != 0 {
			return errTTL
		}
		u, err := s.encode(k, updated)
		if err != nil {
			return err
		}
		if !missing && bytes.Equal(u.Data, o.Data) {
			return s.decode(o, destination)
		}
		if err := s.fits(u); err != nil {
			return err
		}
		var stored store.Object
		if missing {
			stored, err = s.store.Create(ctx, u)
		} else {
			u.ResourceVersion = o.ResourceVersion
			stored, err = s.store.Update(ctx, u)
		}
		if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrAlreadyExists) {
			continue // another write came between the read and this one
		}
		if err != nil {
			return storeError(key, err)
		}
		return s.decode(stored, destination)
	}
}

// Stats implements storage.Interface. The registry asks for it only when its CountMetricPollPeriod is above 0, which
// RESTOptionsGetter leaves at 0.
func (s *Storage) Stats(context.Context) (apistorage.Stats, error) {
	return apistorage.Stats{}, errors.New("the storage keeps no statistics of the store")
}

// ReadinessCheck implements storage.Interface.
func (s *Storage) ReadinessCheck() error {
	return nil
}

// RequestWatchProgress implements storage.Interface: only a watch cache asks for it, and there is none.
func (s *Storage) RequestWatchProgress(context.Context) error {
	return nil
}

// GetCurrentResourceVersion implements storage.Interface.
func (s *Storage) GetCurrentResourceVersion(ctx context.Context) (uint64, error) {
	return s.store.CurrentVersion(ctx)
}

// EnableResourceSizeEstimation implements storage.Interface: the storage estimates no sizes, since only its Stats
// would report them.
func (s *Storage) EnableResourceSizeEstimation(apistorage.KeysFunc) error {
	return nil
}

// CompactRevision implements storage.Interface: only a watch cache asks for it, and there is none.
func (s *Storage) CompactRevision() int64 {
	return 0
}

// key returns the store's key of an object, or, when recursive, of a namespace or of every object. The registry's
// keys of an object are <prefix>/<name> and <prefix>/<namespace>/<name>, and those of a list or a watch <prefix> and
// <prefix>/<namespace>. A name holds no slash, so the number of parts tells them apart.
func (s *Storage) key(key string, recursive bool) (store.Key, error) {
	k := store.Key{Resource: s.resource}
	rest, ok := strings.CutPrefix(key, s.prefix)
	parts := strings.Split(rest, "/") // rest is empty, or starts with a slash
	switch n := len(parts) - 1; {
	case !ok || parts[0] != "" || slices.Contains(parts[1:], ""):
	case recursive && n == 0:
		return k, nil
	case recursive && n == 1:
		k.Namespace = parts[1]
		return k, nil
	case !recursive && n == 1:
		k.Name = parts[1]
		return k, nil
	case !recursive && n == 2:
		k.Namespace, k.Name = parts[1], parts[2]
		return k, nil
	}
	return k, fmt.Errorf("invalid key %q: not a key below %q", key, s.prefix)
}

// keyOf returns the registry's key of k.
func (s *Storage) keyOf(k store.Key) string {
	return path.Join(s.prefix, k.Namespace, k.Name)
}

// read returns the stored objects of k, as the store holds them, with the store's version at which they were read.
// When recursive, those are a page of the objects of k's namespace, or of every namespace, that p's label selector
// takes, within p's limit and maxListBytes, after p's continue token, with the token of the rest. Else, it is k's
// object, if any, read after the version, so that a watch from the version misses none of its changes.
func (s *Storage) read(ctx context.Context, key string, k store.Key, recursive bool, p apistorage.SelectionPredicate) (
	objs []store.Object, version uint64, next string, err error) {
	if recursive {
		res, err := s.store.List(ctx, s.resource, store.ListOptions{
			Namespace: k.Namespace, Selector: p.Label, Limit: p.Limit, MaxBytes: s.maxListBytes, Continue: p.Continue,
		})
		return res.Objects, res.ResourceVersion, res.Continue, storeError(key, err)
	}
	if version, err = s.store.CurrentVersion(ctx); err != nil {
		return nil, 0, "", err
	}
	o, err := s.store.Get(ctx, k)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, version, "", nil
	case err != nil:
		return nil, 0, "", storeError(key, err)
	}
	return []store.Object{o}, version, "", nil
}

// encode returns obj as the store keeps it at k: its encoding, without a resource version, and its labels.
func (s *Storage) encode(k store.Key, obj runtime.Object) (store.Object, error) {
	if err := versioner.PrepareObjectForStorage(obj); err != nil {
		return store.Object{}, err
	}
	data, err := runtime.Encode(s.codec, obj)
	if err != nil {
		return store.Object{}, err
	}
	m, err := meta.Accessor(obj)
	if err != nil {
		return store.Object{}, err
	}
	return store.Object{Key: k, Labels: m.GetLabels(), Data: data}, nil
}

// fits refuses o, encoded, when it takes more than the most that s stores, with the 413 that a request of that size
// gets. A patch could otherwise grow an object over several requests past what one request carries, and the stores
// have no bound of their own, as etcd's limit on a value gives kube-apiserver.
func (s *Storage) fits(o store.Object) error {
	if s.maxObjectBytes > 0 && int64(len(o.Data)) > s.maxObjectBytes {
		return apierrors.NewRequestEntityTooLargeError(fmt.Sprintf("limit is %d", s.maxObjectBytes))
	}
	return nil
}

// decode decodes o into the empty object into, at o's version. The bytes name the API version that is stored, and the
// object names none: an answer names the one that was asked for, but an item of a list would keep the stored one.
func (s *Storage) decode(o store.Object, into runtime.Object) error {
	if _, _, err := s.codec.Decode(o.Data, nil, into); err != nil {
		return apistorage.NewCorruptObjError(s.keyOf(o.Key), err)
	}
	into.GetObjectKind().SetGroupVersionKind(schema.GroupVersionKind{})
	return versioner.UpdateObject(into, o.ResourceVersion)
}

// object returns o decoded into a new object.
func (s *Storage) object(o store.Object) (runtime.Object, error) {
	obj := s.newFunc()
	return obj, s.decode(o, obj)
}

// event returns what predicate p makes of the store's event e, if anything: an Added or a Deleted event by its
// object, and a Modified one by the objects before and after it, which makes it a Modified, an Added, a Deleted of
// the object before at the change's version, or nothing. An empty predicate takes every event as it is.
func (s *Storage) event(e store.Event, p apistorage.SelectionPredicate) (watch.Event, bool, error) {
	obj, err := s.object(e.Object)
	if err != nil {
		return watch.Event{}, false, err
	}
	if p.Empty() {
		return watch.Event{Type: e.Type, Object: obj}, true, nil
	}
	is := matches(p, obj)
	if e.Type != watch.Modified {
		return watch.Event{Type: e.Type, Object: obj}, is, nil
	}
	before := *e.Previous
	before.ResourceVersion = e.Object.ResourceVersion // sent only as a deletion, at the change's version
	prev, err := s.object(before)
	if err != nil {
		return watch.Event{}, false, err
	}
	switch was := matches(p, prev); {
	case was && is:
		return watch.Event{Type: watch.Modified, Object: obj}, true, nil
	case is:
		return watch.Event{Type: watch.Added, Object: obj}, true, nil
	case was:
		return watch.Event{Type: watch.Deleted, Object: prev}, true, nil
	}
	return watch.Event{}, false, nil
}

// watcher is a watch of the storage: the state that it starts with and the store's watch that follows.
type watcher struct {
	s           *Storage
	key         store.Key
	predicate   apistorage.SelectionPredicate
	state       []store.Object     // the page of the state that the watch sends next, each object released once sent
	next        string             // the continue token of the rest of the state, read once the page before is sent
	endBookmark bool               // whether a bookmark marks the end of the state
	events      <-chan store.Event // the store's watch: nil until the state is sent
	last        uint64             // the version of the last change that the watch passed on or left out, or of its start
	interval    time.Duration      // how often the watch gets a bookmark; 0 for never
	ctx         context.Context    // ends the store's watch
	cancel      context.CancelFunc
	result      chan watch.Event // unbuffered: the store's watch holds what the client hasn't taken, within its bounds
	proxy       *watch.ProxyWatcher
}

// run sends the watch's events until it is stopped, its context ends, or the store's watch ends.
func (w *watcher) run() {
	defer close(w.result)
	defer w.cancel()
	for {
		for i, o := range w.state {
			w.state[i] = store.Object{}
			if o.ResourceVersion > w.last {
				continue // the store's watch from the state's version sends it
			}
			obj, err := w.s.object(o)
			if err != nil {
				w.fail(err)
				return
			}
			if matches(w.predicate, obj) && !w.send(watch.Event{Type: watch.Added, Object: obj}) {
				return
			}
		}
		if w.next == "" {
			break
		}
		p := w.predicate
		p.Continue = w.next
		var err error
		if w.state, _, w.next, err = w.s.read(w.ctx, w.s.keyOf(w.key), w.key, true, p); err != nil {
			w.fail(err)
			return
		}
	}
	if w.endBookmark && !w.bookmark(w.last, true) {
		return
	}
	if w.events == nil {
		// The store's watch starts once the state is sent, so that it replays the changes since the list from the
		// store's history, however long the state took to send.
		var err error
		w.events, err = w.s.store.Watch(w.ctx, w.s.resource, store.WatchOptions{
			Namespace: w.key.Namespace, Selector: w.predicate.Label, ResourceVersion: w.last,
		})
		if err != nil {
			w.fail(storeError(w.s.keyOf(w.key), err))
			return
		}
	}
	var tick <-chan time.Time
	if w.interval > 0 {
		ticker := time.NewTicker(w.interval)
		defer ticker.Stop()
		tick = ticker.C
	}
	for {
		select {
		case e, ok := <-w.events:
			if !ok || !w.forward(e) {
				return
			}
		case <-tick:
			if !w.periodicBookmark() {
				return
			}
		case <-w.proxy.StopChan():
			return
		case <-w.ctx.Done():
			return
		}
	}
}

// periodicBookmark sends a bookmark at the store's version once it has sent every change at or below it: by
// CurrentVersion's contract, those are in the store's channel when it returns, ahead of any later one, so the events
// in the channel then are enough to send, each a receive that can't wait.
//
// A store closes the watch of a client that falls behind, and drops the change that it can't take, before its
// version shows: a watch whose channel has closed sends no bookmark, since one at the store's version could pass the
// dropped change, which a client that resumed there would miss. It returns false once the watch ends.
func (w *watcher) periodicBookmark() bool {
	v, err := w.s.store.CurrentVersion(w.ctx)
	if err != nil {
		return true // the next tick tries again
	}
	for range len(w.events) {
		if e, ok := <-w.events; !ok || !w.forward(e) {
			return false
		}
	}
	select {
	case e, ok := <-w.events: // a closed channel shows here, once its events are sent
		if !ok || !w.forward(e) {
			return false
		}
	default:
	}
	return w.bookmark(max(v, w.last), false)
}

// forward sends what the watch's predicate makes of the store's event e, if anything, and returns false once the
// watch ends.
func (w *watcher) forward(e store.Event) bool {
	w.last = e.Object.ResourceVersion
	if w.key.Name != "" && e.Object.Name != w.key.Name {
		return true // a watch of one object
	}
	ev, ok, err := w.s.event(e, w.predicate)
	if err != nil {
		return w.fail(err)
	}
	return !ok || w.send(ev)
}

// bookmark sends a bookmark at version, marked as the end of the state when end is true, and returns false once the
// watch ends.
func (w *watcher) bookmark(version uint64, end bool) bool {
	obj := w.s.newFunc()
	if err := versioner.UpdateObject(obj, version); err != nil {
		return w.fail(err)
	}
	if end {
		if err := apistorage.AnnotateInitialEventsEndBookmark(obj); err != nil {
			return w.fail(err)
		}
	}
	return w.send(watch.Event{Type: watch.Bookmark, Object: obj})
}

// send sends e, unless the watch ends first, and returns false once it has.
func (w *watcher) send(e watch.Event) bool {
	select {
	case w.result <- e:
		return true
	case <-w.proxy.StopChan():
	case <-w.ctx.Done():
	}
	return false
}

// fail sends err, and returns false: the watch ends.
func (w *watcher) fail(err error) bool {
	w.send(errorEvent(err))
	return false
}

// errorWatch returns a watch that sends err and ends.
func errorWatch(err error) watch.Interface {
	ch := make(chan watch.Event, 1)
	ch <- errorEvent(err)
	close(ch)
	return watch.NewProxyWatcher(ch)
}

// errorEvent returns the event that reports err.
func errorEvent(err error) watch.Event {
	var status apierrors.APIStatus
	if !errors.As(err, &status) {
		status = apierrors.NewInternalError(err)
	}
	s := status.Status()
	return watch.Event{Type: watch.Error, Object: &s}
}

// matches says whether p selects obj; an object whose attributes p can't read is not selected.
func matches(p apistorage.SelectionPredicate, obj runtime.Object) bool {
	ok, err := p.Matches(obj)
	return err == nil && ok
}

// parseVersion returns the resource version rv as a number, 0 for "" and "0".
func parseVersion(rv string) (uint64, error) {
	v, err := versioner.ParseResourceVersion(rv)
	if err != nil {
		return 0, apierrors.NewBadRequest(fmt.Sprintf("invalid resource version: %v", err))
	}
	return v, nil
}

// checkVersion returns the error of a read at version that asked for rv: rv ahead of it, or, when exact, another
// version.
func checkVersion(rv uint64, exact bool, version uint64) error {
	switch {
	case rv > version:
		return apistorage.NewTooLargeResourceVersionError(rv, version, 1)
	case exact && rv != version:
		return apierrors.NewResourceExpired(fmt.Sprintf("the store lists at its current version %d, not at %d", version, rv))
	}
	return nil
}

// storeError returns the error of the storage interface for the store's err about key.
func storeError(key string, err error) error {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return apistorage.NewKeyNotFoundError(key, 0)
	case errors.Is(err, store.ErrAlreadyExists):
		return apistorage.NewKeyExistsError(key, 0)
	case errors.Is(err, store.ErrExpired):
		return apierrors.NewResourceExpired("the store no longer holds this resource version or continue token: list again")
	}
	return err
}

// RESTOptionsGetter gives each resource's generic registry a Storage over Store, or over Kept for the resources of
// KeptResources, encoded with Codec, with no watch cache in between. Each Storage stores no object whose encoding takes
// more than MaxObjectBytes, the server's request limit; 0 sets no bound. An answer to a list holds MaxListBytes of
// them at most (see New). A resource lives in one store alone, and each list and watch is of one resource, so a
// resource version is only ever read back by the store that issued it.
type RESTOptionsGetter struct {
	Store          store.Store
	Kept           store.Store
	KeptResources  map[schema.GroupResource]bool
	Codec          runtime.Codec
	MaxObjectBytes int64
	MaxListBytes   int64
}

// GetRESTOptions implements generic.RESTOptionsGetter. CountMetricPollPeriod stays 0, so that the registry never asks
// a Storage for its Stats.
func (g RESTOptionsGetter) GetRESTOptions(resource schema.GroupResource, _ runtime.Object) (generic.RESTOptions, error) {
	s := g.Store
	if g.KeptResources[resource] {
		if g.Kept == nil {
			return generic.RESTOptions{}, fmt.Errorf("%s is kept, and there is no kept store", resource)
		}
		s = g.Kept
	}
	return generic.RESTOptions{
		StorageConfig: &storagebackend.ConfigForResource{Config: storagebackend.Config{Codec: g.Codec}, GroupResource: resource},
		Decorator: func(config *storagebackend.ConfigForResource, prefix string, _ func(runtime.Object) (string, error),
			newFunc, newListFunc func() runtime.Object, _ apistorage.AttrFunc, _ apistorage.IndexerFuncs, _ *cache.Indexers,
		) (apistorage.Interface, factory.DestroyFunc, error) {
			return New(s, config.GroupResource, prefix, config.Codec, g.MaxObjectBytes, g.MaxListBytes, newFunc,
				newListFunc), nil, nil
		},
		ResourcePrefix: resource.Group + "/" + resource.Resource,
	}, nil
}

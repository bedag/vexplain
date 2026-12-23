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
	"context"
	"sync"

	"k8s.io/apiserver/pkg/authorization/authorizer"
	"k8s.io/apiserver/pkg/registry/rest"

	"github.com/bedag/vexplain/internal/apiserver/store"
)

// Options say where the rows' file lies, how large it may grow, and how many lists may wait for it.
type Options struct {
	// Path is the rows' SQLite file, which the rows make when it is missing.
	Path string
	// MaxBytes is the most that the file may grow to.
	MaxBytes int64
	// MaxWaiting is how many lists may wait for the rows at once; another that has to wait fails at once. 0: every
	// one waits.
	MaxWaiting int
	// MaxAnswerBytes is the most bytes of text that the rows of one answer hold.
	MaxAnswerBytes int64
}

// Rows are the hub's evidence as rows, which follow the hub's store, and the storage of EvidenceRow that reads them.
type Rows struct {
	follower *follower
	decl     *declarations
	maxBytes int           // the most bytes of text in the rows of one answer
	waiting  chan struct{} // a place for each list that waits; nil: every one waits

	mu   sync.Mutex
	ran  chan struct{}      // closed once Run has ended; nil while it never began
	ctx  context.Context    // ends with Close
	stop context.CancelFunc // ends ctx
}

// madeBy is the program's digest, read once for every file that the process opens.
var madeBy = sync.OnceValues(executable)

// New returns the rows of s as o says. It opens nothing yet.
func New(s store.Store, o Options) *Rows {
	d := newDeclarations()
	open := func(ctx context.Context) (*file, error) {
		program, err := madeBy()
		if err != nil {
			return nil, err
		}
		return openFile(ctx, o.Path, o.MaxBytes, program)
	}
	r := &Rows{follower: newFollower(s, open, d), decl: d, maxBytes: int(o.MaxAnswerBytes)}
	if o.MaxWaiting > 0 {
		r.waiting = make(chan struct{}, o.MaxWaiting)
	}
	r.ctx, r.stop = context.WithCancel(context.Background())
	return r
}

// Run follows the store until ctx ends or Close is called. While the file can't be opened, every list says why.
func (r *Rows) Run(ctx context.Context) {
	r.mu.Lock()
	if r.ctx.Err() != nil || r.ran != nil {
		r.mu.Unlock()
		return
	}
	ran := make(chan struct{})
	r.ran = ran
	r.mu.Unlock()
	defer close(ran)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(r.ctx, cancel)()
	r.follower.run(ctx)
}

// REST returns the storage of EvidenceRow, which asks a whether the caller may get each type; a nil authorizer allows
// everything, as the handler chain does.
func (r *Rows) REST(a authorizer.Authorizer) rest.Storage { return &storage{rows: r, authorizer: a} }

// Close ends Run and waits for its end, if it ever ran. Call it once every list has returned: the file closes without
// waiting for a snapshot.
func (r *Rows) Close() error {
	r.mu.Lock()
	r.stop()
	ran := r.ran
	r.mu.Unlock()
	if ran != nil {
		<-ran
	}
	return nil
}

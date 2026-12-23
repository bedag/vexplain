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

// Package ask binds a person's yes to what they were asked. Before vexplain-mcp writes in a person's name, it asks the
// person in their own client, and the client sends the answer back with a state that the server signed when it asked.
// The state names the person, the tool and what the question was about, and holds for ten minutes; what each answer led
// to, a write, a failed write or a no, is remembered for as long, so that a client that repeats it gets the first
// answer and nothing is written twice, nor after a no.
package ask

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"time"

	"k8s.io/utils/clock"

	"github.com/bedag/vexplain/internal/agent/identity"
)

// validFor is how long a question's yes holds, and how long a spent yes is remembered.
const validFor = 10 * time.Minute

var (
	// ErrRefused is a state that this process didn't sign for the person and the tool, or that is older than ten
	// minutes.
	ErrRefused = errors.New("the answer is to no question of this server's for the caller and the tool, or is too old")
	// ErrChanged is a state of the caller's for the tool whose question was about something else than now.
	ErrChanged = errors.New("what the question was about has changed since it was asked")
)

// Question is what a person is asked: three lines, and what a yes is bound to besides them, such as the cases, their
// attempts and the numbers that the lines show.
type Question struct {
	Lines [3]string
	About []byte
}

// Asker signs a question's state with a key of its process, and remembers for ten minutes what each yes led to.
//
// A caller reads the question, checks the answer and writes within Serially, so that a repeat of a yes, or a yes to
// the same question asked twice, that arrives while the first one writes waits for it, and finds it spent or the
// question changed.
//
// shortcut: one lock for every person's writes, which are rare and paced by people; take a lock per person when they
// wait on each other.
type Asker struct {
	writing sync.Mutex

	key []byte
	clk clock.PassiveClock

	mu    sync.Mutex // guards spent alone
	spent map[string]spentYes
}

// spentYes is what a yes led to, and when.
type spentYes struct {
	answer any
	at     time.Time
}

// The parts of a state: when it was issued, the digest of the question, and the signature over both with the person
// and the tool.
const (
	issuedSize = 8
	digestSize = sha256.Size
	stateSize  = issuedSize + digestSize + sha256.Size
)

// NewAsker returns an Asker with a new random key, so that no state of another process, or of an earlier one, holds.
func NewAsker(clk clock.PassiveClock) *Asker {
	key := make([]byte, 32)
	_, _ = rand.Read(key) // never fails: the runtime crashes rather than return a weak key
	return &Asker{key: key, clk: clk, spent: map[string]spentYes{}}
}

// State returns the signed state of asking the person q for the tool, now.
func (a *Asker) State(who identity.Caller, tool string, q Question) string {
	raw := make([]byte, 0, stateSize)
	raw = binary.BigEndian.AppendUint64(raw, uint64(a.clk.Now().UnixNano()))
	raw = append(raw, digest(q)...)
	raw = append(raw, a.sign(who, tool, raw)...)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// Check returns ErrChanged when q isn't what was asked, and ErrRefused for a state that is forged, older than ten
// minutes, another person's or another tool's. The person and the tool are checked before what the question was
// about, so that ErrChanged says that the state is the caller's own.
func (a *Asker) Check(state string, who identity.Caller, tool string, q Question) error {
	raw, err := base64.RawURLEncoding.DecodeString(state)
	// The decoder skips line breaks: a state is taken only as it was written, since a spent yes is known by its text.
	if err != nil || len(raw) != stateSize || base64.RawURLEncoding.EncodeToString(raw) != state {
		return ErrRefused
	}
	signed, signature := raw[:issuedSize+digestSize], raw[issuedSize+digestSize:]
	if !hmac.Equal(signature, a.sign(who, tool, signed)) {
		return ErrRefused
	}
	issued := time.Unix(0, int64(binary.BigEndian.Uint64(raw[:issuedSize])))
	if age := a.clk.Since(issued); age > validFor || age < 0 {
		return ErrRefused
	}
	if !hmac.Equal(digest(q), raw[issuedSize:issuedSize+digestSize]) {
		return ErrChanged
	}
	return nil
}

// digest returns the digest of the question's lines and what it is about, each line written with its length.
func digest(q Question) []byte {
	h := sha256.New()
	for _, line := range q.Lines {
		_, _ = h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(line))))
		_, _ = h.Write([]byte(line))
	}
	_, _ = h.Write(q.About)
	return h.Sum(nil)
}

// Serially runs f while no other f of the Asker runs.
func (a *Asker) Serially(f func()) {
	a.writing.Lock()
	defer a.writing.Unlock()
	f()
}

// sign returns the signature of the state's issue and digest for the person, with their groups in any order, and the
// tool. Each string is written with its length, so that no two of them run into each other.
func (a *Asker) sign(who identity.Caller, tool string, signed []byte) []byte {
	mac := hmac.New(sha256.New, a.key)
	write := func(s string) {
		_, _ = mac.Write(binary.BigEndian.AppendUint32(nil, uint32(len(s))))
		_, _ = mac.Write([]byte(s))
	}
	write(who.Name)
	groups := slices.Sorted(slices.Values(who.Groups))
	_, _ = mac.Write(binary.BigEndian.AppendUint32(nil, uint32(len(groups))))
	for _, g := range groups {
		write(g)
	}
	write(tool)
	_, _ = mac.Write(signed)
	return mac.Sum(nil)
}

// Spent returns what the yes of state led to, and whether it was spent.
func (a *Asker) Spent(state string) (answer any, spent bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.spent[state]
	if !ok || a.clk.Since(s.at) > validFor {
		return nil, false
	}
	return s.answer, true
}

// Spend remembers what the yes of state led to for ten minutes, and forgets the yeses older than that.
func (a *Asker) Spend(state string, answer any) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.clk.Now()
	for k, s := range a.spent {
		if now.Sub(s.at) > validFor {
			delete(a.spent, k)
		}
	}
	a.spent[state] = spentYes{answer: answer, at: now}
}

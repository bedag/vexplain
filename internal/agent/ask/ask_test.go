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

package ask_test

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	clocktesting "k8s.io/utils/clock/testing"

	"github.com/bedag/vexplain/internal/agent/ask"
	"github.com/bedag/vexplain/internal/agent/identity"
)

const start = "start_investigation"

var (
	alice = identity.Caller{Name: "idp:alice", Groups: []string{"idp:soc", "idp:all"}}
	asked = ask.Question{Lines: [3]string{"Start an investigation of 12 cases.", "3 already settled.", "Note: none."},
		About: []byte("kind: Investigation\n12 3\n")}
)

func TestAStateChecksForItsPersonToolAndQuestion(t *testing.T) {
	clk := clocktesting.NewFakePassiveClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	a := ask.NewAsker(clk)
	state := a.State(alice, start, asked)

	require.NoError(t, a.Check(state, alice, start, asked))
	reordered := identity.Caller{Name: alice.Name, Groups: []string{"idp:all", "idp:soc"}}
	require.NoError(t, a.Check(state, reordered, start, asked), "the groups' order is no other person")
	changed := asked
	changed.About = []byte("kind: Investigation\n13 3\n")
	require.ErrorIs(t, a.Check(state, alice, start, changed), ask.ErrChanged)
	shown := asked
	shown.Lines[2] = "Note: another line."
	require.ErrorIs(t, a.Check(state, alice, start, shown), ask.ErrChanged, "a yes is bound to the lines too")
	require.ErrorIs(t, a.Check(state[:10]+"\n"+state[10:], alice, start, asked), ask.ErrRefused,
		"a state with a line break is no state of this server's")

	bob := identity.Caller{Name: "idp:bob", Groups: alice.Groups}
	require.ErrorIs(t, a.Check(state, bob, start, asked), ask.ErrRefused, "another person")
	fewer := identity.Caller{Name: alice.Name, Groups: alice.Groups[:1]}
	require.ErrorIs(t, a.Check(state, fewer, start, asked), ask.ErrRefused, "other groups")
	require.ErrorIs(t, a.Check(state, alice, "stop_investigation", asked), ask.ErrRefused, "another tool")
	require.ErrorIs(t, a.Check(bob.Name+state, alice, start, asked), ask.ErrRefused, "no state")
	require.ErrorIs(t, a.Check("", alice, start, asked), ask.ErrRefused, "no state")

	raw, err := base64.RawURLEncoding.DecodeString(state)
	require.NoError(t, err)
	for i := range raw {
		forged := append([]byte(nil), raw...)
		forged[i] ^= 1
		require.ErrorIs(t, a.Check(base64.RawURLEncoding.EncodeToString(forged), alice, start, asked), ask.ErrRefused,
			"a changed byte %d", i)
	}

	clk.SetTime(clk.Now().Add(10 * time.Minute))
	require.NoError(t, a.Check(state, alice, start, asked), "ten minutes hold")
	clk.SetTime(clk.Now().Add(time.Minute))
	require.ErrorIs(t, a.Check(state, alice, start, asked), ask.ErrRefused, "eleven minutes")
}

func TestANewProcessRefusesAnOldState(t *testing.T) {
	clk := clocktesting.NewFakePassiveClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	state := ask.NewAsker(clk).State(alice, start, asked)
	require.ErrorIs(t, ask.NewAsker(clk).Check(state, alice, start, asked), ask.ErrRefused)
}

func TestAYesIsSpentForTenMinutes(t *testing.T) {
	clk := clocktesting.NewFakePassiveClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	a := ask.NewAsker(clk)
	state := a.State(alice, start, asked)
	_, spent := a.Spent(state)
	require.False(t, spent)

	a.Spend(state, "written")
	answer, spent := a.Spent(state)
	require.True(t, spent)
	require.Equal(t, "written", answer)

	clk.SetTime(clk.Now().Add(10*time.Minute + time.Second))
	a.Spend(a.State(alice, start, asked), "another")
	_, spent = a.Spent(state)
	require.False(t, spent, "forgotten after ten minutes")
}

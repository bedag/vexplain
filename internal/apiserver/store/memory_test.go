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

package store_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/bedag/vexplain/internal/apiserver/store"
	"github.com/bedag/vexplain/internal/apiserver/store/storetest"
)

func TestMemoryPassesTheConformanceSuite(t *testing.T) {
	opts := store.Options{History: 100, Buffer: 100}
	storetest.Run(t, opts, func(t *testing.T) store.Store { return store.NewMemory(opts) })
}

func TestNewMemoryRefusesNoHistoryOrNoBuffer(t *testing.T) {
	require.Panics(t, func() { store.NewMemory(store.Options{Buffer: 1}) })
	require.Panics(t, func() { store.NewMemory(store.Options{History: 1}) })
}

// Copyright 2026 The Inspektor Gadget authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ebpfoperator

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadgets"
)

func TestShrinkUnusedNestedMap(t *testing.T) {
	newSpec := func() *ebpf.CollectionSpec {
		return &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{
			gadgets.NestedMntNsMapName: {Type: ebpf.Hash, KeySize: 8, ValueSize: 8, MaxEntries: 16384},
			gadgets.MntNsFilterMapName: {Type: ebpf.Hash, KeySize: 8, ValueSize: 4, MaxEntries: 1024},
		}}
	}

	// Not replaced: the gadget never reads it.
	spec := newSpec()
	shrinkUnusedNestedMap(spec, map[string]*ebpf.Map{})
	require.Equal(t, uint32(1), spec.Maps[gadgets.NestedMntNsMapName].MaxEntries)
	require.Equal(t, uint32(1024), spec.Maps[gadgets.MntNsFilterMapName].MaxEntries)

	// Replaced by the map of the tracker: the spec must stay compatible.
	spec = newSpec()
	shrinkUnusedNestedMap(spec, map[string]*ebpf.Map{gadgets.NestedMntNsMapName: nil})
	require.Equal(t, uint32(16384), spec.Maps[gadgets.NestedMntNsMapName].MaxEntries)

	// A gadget image built before the map existed.
	old := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{}}
	shrinkUnusedNestedMap(old, map[string]*ebpf.Map{})
	require.Empty(t, old.Maps)
}

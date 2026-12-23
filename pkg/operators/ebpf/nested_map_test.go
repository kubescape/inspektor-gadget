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
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadgets"
)

func TestDisableNestedFilterWithoutMapShrinks(t *testing.T) {
	newSpec := func() *ebpf.CollectionSpec {
		return &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{
			gadgets.NestedMntNsMapName: {Type: ebpf.Hash, KeySize: 8, ValueSize: 8, MaxEntries: 16384},
			gadgets.MntNsFilterMapName: {Type: ebpf.Hash, KeySize: 8, ValueSize: 4, MaxEntries: 1024},
			gadgets.NestedNetnsMapName: {Type: ebpf.LRUHash, KeySize: 4, ValueSize: 4, MaxEntries: 4096},
		}}
	}

	// Not replaced: the gadget never reads it.
	spec := newSpec()
	disableNestedFilterWithoutMap(spec, map[string]*ebpf.Map{})
	require.Equal(t, uint32(1), spec.Maps[gadgets.NestedMntNsMapName].MaxEntries)
	require.Equal(t, uint32(1024), spec.Maps[gadgets.MntNsFilterMapName].MaxEntries)
	require.Equal(t, uint32(1), spec.Maps[gadgets.NestedNetnsMapName].MaxEntries)

	// Replaced by the map of the tracker: the spec must stay compatible.
	spec = newSpec()
	disableNestedFilterWithoutMap(spec, map[string]*ebpf.Map{gadgets.NestedMntNsMapName: nil})
	require.Equal(t, uint32(16384), spec.Maps[gadgets.NestedMntNsMapName].MaxEntries)
	require.Equal(t, uint32(1), spec.Maps[gadgets.NestedNetnsMapName].MaxEntries,
		"not replaced: the gadget keeps no packet without socket record")

	// Both replaced.
	spec = newSpec()
	disableNestedFilterWithoutMap(spec, map[string]*ebpf.Map{gadgets.NestedMntNsMapName: nil, gadgets.NestedNetnsMapName: nil})
	require.Equal(t, uint32(4096), spec.Maps[gadgets.NestedNetnsMapName].MaxEntries)

	// A gadget image built before the map existed.
	old := &ebpf.CollectionSpec{Maps: map[string]*ebpf.MapSpec{}}
	disableNestedFilterWithoutMap(old, map[string]*ebpf.Map{})
	require.Empty(t, old.Maps)
}

const nestedFilterVarSource = `
const volatile _Bool gadget_filter_nested = 0;
__attribute__((section("socket"), used)) int prog(void *ctx)
{
	return gadget_filter_nested;
}
char _license[] __attribute__((section("license"), used)) = "GPL";
`

// TestDisableNestedFilterWithoutMapVariable: a gadget whose map was not
// replaced (the map of its image is not compatible) must not filter with its
// own, empty map, also when the gadget context turned the filter on.
func TestDisableNestedFilterWithoutMapVariable(t *testing.T) {
	clang, err := exec.LookPath("clang")
	if err != nil {
		t.Skip("the test needs clang")
	}
	dir := t.TempDir()
	src, obj := filepath.Join(dir, "v.bpf.c"), filepath.Join(dir, "v.bpf.o")
	require.NoError(t, os.WriteFile(src, []byte(nestedFilterVarSource), 0o600))
	out, err := exec.Command(clang, "-target", "bpf", "-O2", "-g", "-c", src, "-o", obj).CombinedOutput()
	require.NoError(t, err, string(out))

	for name, tc := range map[string]struct {
		replacements map[string]*ebpf.Map
		want         bool
	}{
		"not replaced": {replacements: map[string]*ebpf.Map{}, want: false},
		"replaced":     {replacements: map[string]*ebpf.Map{gadgets.NestedMntNsMapName: nil}, want: true},
	} {
		t.Run(name, func(t *testing.T) {
			spec, err := ebpf.LoadCollectionSpec(obj)
			require.NoError(t, err)
			v := spec.Variables[gadgets.FilterNestedName]
			require.NotNil(t, v)
			require.NoError(t, v.Set(true))

			disableNestedFilterWithoutMap(spec, tc.replacements)

			var got bool
			require.NoError(t, v.Get(&got))
			require.Equal(t, tc.want, got)
		})
	}
}

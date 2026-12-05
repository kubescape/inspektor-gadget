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

package nestedcontainers

import (
	"encoding/binary"
	"errors"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadgets"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
)

func lookupFrom(entries map[uint64]Entry) func(uint64) (Entry, bool) {
	return func(mntns uint64) (Entry, bool) {
		e, ok := entries[mntns]
		return e, ok
	}
}

func TestResolve(t *testing.T) {
	// 10 and 20 are containers. 11 was created from 10, 12 from 11. The
	// namespace 13 was created from 12 after 11 was freed: 11 has no entry
	// any more. 21 was created from an earlier namespace with the id 20.
	entries := map[uint64]Entry{
		10: {Gen: 100},
		11: {Gen: 101, Ancestors: [MaxDepth]uint64{10}, AncestorGens: [MaxDepth]uint64{100}},
		12: {Gen: 102, Ancestors: [MaxDepth]uint64{11, 10}, AncestorGens: [MaxDepth]uint64{101, 100}},
		13: {Gen: 103, Ancestors: [MaxDepth]uint64{12, 11, 10}, AncestorGens: [MaxDepth]uint64{102, 101, 100}},
		20: {Gen: 201},
		14: {Gen: 104, Freed: 1, Ancestors: [MaxDepth]uint64{10}, AncestorGens: [MaxDepth]uint64{100}},
		21: {Gen: 150, Ancestors: [MaxDepth]uint64{20}, AncestorGens: [MaxDepth]uint64{200}},
	}
	delete(entries, 11)
	known := func(mntns uint64) bool { return mntns == 10 || mntns == 20 }

	for name, tc := range map[string]struct {
		mntns uint64
		want  uint64
		found bool
	}{
		"grandchild":                     {mntns: 12, want: 10, found: true},
		"a namespace in between is gone": {mntns: 13, want: 10, found: true},
		"the container itself":           {mntns: 10},
		// An event read after its namespace was freed.
		"the namespace is freed": {mntns: 14, want: 10, found: true},
		"unknown namespace":      {mntns: 99},
		// The id 20 belongs to another namespace now: 21 is not below it.
		"the id of the ancestor was reused": {mntns: 21},
	} {
		t.Run(name, func(t *testing.T) {
			got, found := resolve(tc.mntns, lookupFrom(entries), known)
			require.Equal(t, tc.found, found)
			require.Equal(t, tc.want, got)
		})
	}

	// The nearest known ancestor wins.
	got, found := resolve(13, lookupFrom(entries), func(m uint64) bool { return m == 12 || m == 10 })
	require.True(t, found)
	require.Equal(t, uint64(12), got)

	// A known ancestor whose entry is gone is not trusted.
	_, found = resolve(12, lookupFrom(entries), func(m uint64) bool { return m == 11 })
	require.False(t, found)
}

func TestAncestorsFromEdges(t *testing.T) {
	// 200 was created from 100, 300 from 200, and so on down to 700.
	edges := map[uint64]uint64{200: 100, 300: 200, 400: 300, 500: 400, 600: 500, 700: 600, 900: 800}
	order, ancestors := ancestorsFromEdges(edges)

	require.Equal(t, []uint64{200}, ancestors[300][:1], "the nearest ancestor comes first")
	require.Equal(t, []uint64{200, 100}, ancestors[300])
	require.Equal(t, []uint64{400, 300, 200, 100}, ancestors[500])
	// More than MaxDepth: the oldest ones are kept, they are the containers.
	require.Equal(t, []uint64{400, 300, 200, 100}, ancestors[700])
	require.Empty(t, ancestors[100], "a namespace that is only a parent has no ancestors")
	require.Empty(t, ancestors[800])

	// Every namespace comes after its ancestors.
	position := make(map[uint64]int)
	for i, mntns := range order {
		position[mntns] = i
	}
	require.Len(t, order, 9)
	for mntns, list := range ancestors {
		for _, ancestor := range list {
			require.Less(t, position[ancestor], position[mntns])
		}
	}

	// A cycle (a wrong guess) must end.
	_, ancestors = ancestorsFromEdges(map[uint64]uint64{1: 2, 2: 1})
	require.LessOrEqual(t, len(ancestors[1]), MaxDepth)
}

// TestMapSpec keeps MapSpec, used to build a map by hand, equal to the map of
// the eBPF object.
func TestMapSpec(t *testing.T) {
	spec, err := loadNestedmntns()
	require.NoError(t, err)
	m := spec.Maps[gadgets.NestedMntNsMapName]
	require.NotNil(t, m)
	require.Equal(t, MapSpec.Type, m.Type)
	require.Equal(t, MapSpec.KeySize, m.KeySize)
	require.Equal(t, MapSpec.ValueSize, m.ValueSize)
	require.Equal(t, MapSpec.MaxEntries, m.MaxEntries)
	require.Equal(t, int(MapSpec.ValueSize), binary.Size(Entry{}))
}

func TestEdgesFromProcs(t *testing.T) {
	const host = 1
	procs := map[int]procInfo{
		1:  {ppid: 0, mntns: host},
		50: {ppid: 1, mntns: host}, // the shim of container 100, on the host
		// Container 100: its processes are children of a host process.
		60: {ppid: 50, mntns: 100},
		61: {ppid: 60, mntns: 100},
		// Nested container 200, started by a process of container 100.
		70: {ppid: 61, mntns: 200},
		71: {ppid: 70, mntns: 200},
		// A process that entered container 200 from the host (exec).
		72: {ppid: 50, mntns: 300},
		// Namespace 400, created below the nested container.
		80: {ppid: 71, mntns: 400},
		// A process whose parent is gone.
		90: {ppid: 4242, mntns: 500},
		// Namespace 600 has a process started from a container (the nested
		// runtime) and one that came from the host: it is not nested.
		95: {ppid: 61, mntns: 600},
		96: {ppid: 50, mntns: 600},
	}

	require.Equal(t, map[uint64]uint64{200: 100, 400: 200}, edgesFromProcs(procs, host))
}

type fakeVarSetter map[string]any

func (f fakeVarSetter) SetVar(name string, value any) { f[name] = value }

func TestSetFilterVarsNotRunning(t *testing.T) {
	Stop()
	vars := fakeVarSetter{}
	SetFilterVars(vars)
	require.Empty(t, vars, "a gadget gets nothing when the tracker does not run")
}

func TestStartOrWarnFailure(t *testing.T) {
	Stop()
	start = func() error { return errors.New("no such function") }
	t.Cleanup(func() { start = Start })

	require.False(t, StartOrWarn(), "a tracker that cannot start is reported, not fatal")
	require.Nil(t, Map())

	vars := fakeVarSetter{}
	SetFilterVars(vars)
	require.Empty(t, vars)
}

func mntnsOf(t *testing.T, pid int) uint64 {
	t.Helper()
	var st syscall.Stat_t
	require.NoError(t, syscall.Stat("/proc/"+strconv.Itoa(pid)+"/ns/mnt", &st))
	return st.Ino
}

func ancestorsOf(t *testing.T, mntns uint64) []uint64 {
	t.Helper()
	e, ok := Lookup(mntns)
	require.True(t, ok, "the namespace %d must be recorded", mntns)
	var list []uint64
	for _, a := range e.Ancestors {
		if a != 0 {
			list = append(list, a)
		}
	}
	return list
}

// TestTracker runs with each way of attaching to copy_mnt_ns.
func TestTracker(t *testing.T) {
	utils.RequireRoot(t)
	utils.HostInit(t)

	for _, mode := range []string{ModeFexit, ModeKprobe} {
		t.Run(mode, func(t *testing.T) {
			Stop()
			forceKprobe = mode == ModeKprobe
			t.Cleanup(func() { forceKprobe = false })

			require.Nil(t, Map(), "no map before the tracker starts")
			_, ok := Lookup(1)
			require.False(t, ok)

			require.NoError(t, Start())
			t.Cleanup(Stop)
			if Mode() != mode {
				t.Skipf("this kernel does not support %s here, the tracker uses %s", mode, Mode())
			}
			testTracker(t)
		})
	}
}

func testTracker(t *testing.T) {
	require.NoError(t, Start(), "a second start is accepted")
	require.NotNil(t, Map())

	vars := fakeVarSetter{}
	SetFilterVars(vars)
	require.Equal(t, fakeVarSetter{
		gadgets.NestedMntNsMapName: Map(),
		gadgets.FilterNestedName:   true,
	}, vars)

	// The runner is a thread in a mount namespace of its own. It plays the
	// container, and what it starts plays the nested containers.
	runner := utils.NewRunnerWithTest(t, nil)
	isRunner := func(m uint64) bool { return m == runner.Info.MountNsID }

	t.Run("a namespace created from the host has no ancestors", func(t *testing.T) {
		host, err := hostMntns()
		require.NoError(t, err)
		if mntnsOf(t, os.Getpid()) != host {
			t.Skip("the test does not run in the host mount namespace")
		}
		require.Empty(t, ancestorsOf(t, runner.Info.MountNsID))
	})

	t.Run("a namespace created from a container", func(t *testing.T) {
		child := utils.StartNestedChild(t, runner)
		require.NotEqual(t, runner.Info.MountNsID, child.MntnsID)

		require.Equal(t, runner.Info.MountNsID, ancestorsOf(t, child.MntnsID)[0])

		got, ok := Resolve(child.MntnsID, isRunner)
		require.True(t, ok)
		require.Equal(t, runner.Info.MountNsID, got)

		// The entry is marked when the namespace is freed, and kept: the
		// last events of a nested container are read after it ended.
		child.Stop()
		require.Eventually(t, func() bool {
			e, ok := Lookup(child.MntnsID)
			return ok && e.Freed != 0
		}, 5*time.Second, 50*time.Millisecond, "the entry of a freed namespace must be marked")
		got, ok = Resolve(child.MntnsID, isRunner)
		require.True(t, ok, "an event read after its nested container ended must still resolve")
		require.Equal(t, runner.Info.MountNsID, got)
	})

	t.Run("a namespace created from a freed one", func(t *testing.T) {
		// The entry of the runner is left from an earlier namespace with
		// its id, whose creation was missed: it is not an ancestor.
		e, ok := Lookup(runner.Info.MountNsID)
		require.True(t, ok)
		stale := e
		stale.Freed = 1
		require.NoError(t, Map().Put(runner.Info.MountNsID, stale))

		child := utils.StartNestedChild(t, runner)
		now, ok := Lookup(runner.Info.MountNsID)
		require.True(t, ok)
		require.Zero(t, now.Freed)
		require.NotEqual(t, e.Gen, now.Gen, "a freed entry must be replaced, not used as the parent")
		got, ok := Resolve(child.MntnsID, isRunner)
		require.True(t, ok)
		require.Equal(t, runner.Info.MountNsID, got)
	})

	t.Run("a chain of two", func(t *testing.T) {
		child := utils.StartNestedChild(t, runner, utils.NestedChildUnshare)
		require.NotEqual(t, child.FirstMntnsID, child.MntnsID)

		require.Equal(t, []uint64{child.FirstMntnsID, runner.Info.MountNsID}, ancestorsOf(t, child.MntnsID)[:2])

		got, ok := Resolve(child.MntnsID, isRunner)
		require.True(t, ok)
		require.Equal(t, runner.Info.MountNsID, got)
	})

	t.Run("the namespace in between is freed", func(t *testing.T) {
		child := utils.StartNestedChild(t, runner, utils.NestedChildUnshare)
		// What the kernel does when the first namespace of the child is
		// freed. (Other threads of the child keep it here.)
		require.NoError(t, Map().Delete(child.FirstMntnsID))

		got, ok := Resolve(child.MntnsID, isRunner)
		require.True(t, ok, "a nested process must not leave its container by dropping a namespace in between")
		require.Equal(t, runner.Info.MountNsID, got)
	})

	t.Run("deeper than the ancestors that are kept", func(t *testing.T) {
		actions := make([]string, MaxDepth+2)
		for i := range actions {
			actions[i] = utils.NestedChildUnshare
		}
		child := utils.StartNestedChild(t, runner, actions...)

		got, ok := Resolve(child.MntnsID, isRunner)
		require.True(t, ok, "the oldest ancestors are the ones that are kept")
		require.Equal(t, runner.Info.MountNsID, got)
	})

	t.Run("the entry of the ancestor was replaced", func(t *testing.T) {
		child := utils.StartNestedChild(t, runner)
		_, ok := Resolve(child.MntnsID, isRunner)
		require.True(t, ok)

		// What the kernel does when the id of the runner namespace is given
		// to a new namespace: a new entry, with a new generation.
		e, ok := Lookup(runner.Info.MountNsID)
		require.True(t, ok)
		e.Gen += 1000
		require.NoError(t, Map().Put(runner.Info.MountNsID, e))

		_, ok = Resolve(child.MntnsID, isRunner)
		require.False(t, ok, "a namespace must not be attributed to the next owner of the id of its ancestor")
	})
}

// TestTrackerScan checks that namespaces created before the tracker starts
// are found.
func TestTrackerScan(t *testing.T) {
	utils.RequireRoot(t)
	utils.HostInit(t)

	runner := utils.NewRunnerWithTest(t, nil)
	child := utils.StartNestedChild(t, runner)

	Stop()
	require.NoError(t, Start())
	t.Cleanup(Stop)

	// The child is a child process of the test, whose own mount namespace
	// is not the one of the runner thread: the scan goes by process parent
	// and so finds the namespace of the test process.
	host, err := hostMntns()
	require.NoError(t, err)
	own := mntnsOf(t, os.Getpid())
	if own == host {
		_, ok := Lookup(child.MntnsID)
		require.False(t, ok, "a child of a host process is not nested")
		return
	}
	// The namespace of the test can itself have ancestors.
	require.Equal(t, own, ancestorsOf(t, child.MntnsID)[0])
	got, ok := Resolve(child.MntnsID, func(m uint64) bool { return m == own })
	require.True(t, ok)
	require.Equal(t, own, got)
}

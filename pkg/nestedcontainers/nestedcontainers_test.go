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

func parentsFrom(edges map[uint64]uint64) func(uint64) (uint64, bool) {
	return func(mntns uint64) (uint64, bool) {
		p, ok := edges[mntns]
		return p, ok
	}
}

func TestResolve(t *testing.T) {
	// 10 is a container. 11 was created from it, 12 from 11, and so on.
	edges := map[uint64]uint64{11: 10, 12: 11, 13: 12, 14: 13, 15: 14, 21: 20}
	known := func(mntns uint64) bool { return mntns == 10 }

	for name, tc := range map[string]struct {
		mntns uint64
		want  uint64
		found bool
	}{
		"child":                {mntns: 11, want: 10, found: true},
		"grandchild":           {mntns: 12, want: 10, found: true},
		"at the depth limit":   {mntns: 14, want: 10, found: true},
		"beyond the limit":     {mntns: 15},
		"the container itself": {mntns: 10},
		"unknown namespace":    {mntns: 99},
		"other ancestor":       {mntns: 21},
	} {
		t.Run(name, func(t *testing.T) {
			got, found := resolve(tc.mntns, parentsFrom(edges), known)
			require.Equal(t, tc.found, found)
			require.Equal(t, tc.want, got)
		})
	}

	// A cycle ends at the depth limit.
	_, found := resolve(31, parentsFrom(map[uint64]uint64{31: 32, 32: 31}), known)
	require.False(t, found)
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

func TestTracker(t *testing.T) {
	utils.RequireRoot(t)
	utils.HostInit(t)

	require.Nil(t, Map(), "no map before the tracker starts")
	_, ok := Parent(1)
	require.False(t, ok)

	require.NoError(t, Start())
	t.Cleanup(Stop)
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

	t.Run("a namespace created from the host is not recorded", func(t *testing.T) {
		host, err := hostMntns()
		require.NoError(t, err)
		if mntnsOf(t, os.Getpid()) != host {
			t.Skip("the test does not run in the host mount namespace")
		}
		_, ok := Parent(runner.Info.MountNsID)
		require.False(t, ok)
	})

	t.Run("a namespace created from a container", func(t *testing.T) {
		child := utils.StartNestedChild(t, runner)
		require.NotEqual(t, runner.Info.MountNsID, child.MntnsID)

		parent, ok := Parent(child.MntnsID)
		require.True(t, ok, "the nested namespace must be recorded")
		require.Equal(t, runner.Info.MountNsID, parent)

		got, ok := Resolve(child.MntnsID, func(m uint64) bool { return m == runner.Info.MountNsID })
		require.True(t, ok)
		require.Equal(t, runner.Info.MountNsID, got)

		// The entry goes away with the namespace: its id can be reused.
		child.Stop()
		require.Eventually(t, func() bool {
			_, ok := Parent(child.MntnsID)
			return !ok
		}, 5*time.Second, 50*time.Millisecond, "the entry of a freed namespace must be deleted")
	})

	t.Run("a chain of two", func(t *testing.T) {
		child := utils.StartNestedChild(t, runner, utils.NestedChildUnshare)
		require.NotEqual(t, child.FirstMntnsID, child.MntnsID)

		parent, ok := Parent(child.MntnsID)
		require.True(t, ok)
		require.Equal(t, child.FirstMntnsID, parent)
		parent, ok = Parent(child.FirstMntnsID)
		require.True(t, ok)
		require.Equal(t, runner.Info.MountNsID, parent)

		got, ok := Resolve(child.MntnsID, func(m uint64) bool { return m == runner.Info.MountNsID })
		require.True(t, ok)
		require.Equal(t, runner.Info.MountNsID, got)
	})

	t.Run("forget below a container", func(t *testing.T) {
		child := utils.StartNestedChild(t, runner, utils.NestedChildUnshare)
		other := utils.NewRunnerWithTest(t, nil)
		otherChild := utils.StartNestedChild(t, other)

		ForgetBelow(runner.Info.MountNsID)

		_, ok := Parent(child.MntnsID)
		require.False(t, ok)
		_, ok = Parent(child.FirstMntnsID)
		require.False(t, ok)
		_, ok = Parent(otherChild.MntnsID)
		require.True(t, ok, "the entries of another container stay")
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
	parent, ok := Parent(child.MntnsID)
	host, err := hostMntns()
	require.NoError(t, err)
	if mntnsOf(t, os.Getpid()) == host {
		require.False(t, ok, "a child of a host process is not nested")
		return
	}
	require.True(t, ok)
	require.Equal(t, mntnsOf(t, os.Getpid()), parent)
}

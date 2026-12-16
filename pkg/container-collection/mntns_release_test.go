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

package containercollection

import (
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	types "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

// nsInode returns the inode of the test process's namespace of the given type.
func nsInode(t *testing.T, ns string) uint64 {
	t.Helper()
	var st unix.Stat_t
	require.NoError(t, unix.Stat(fmt.Sprintf("/proc/%d/ns/%s", os.Getpid(), ns), &st))
	return st.Ino
}

// holds reports whether fd is still an open reference to the namespace inode ino.
func holds(fd int, ino uint64) bool {
	var st unix.Stat_t
	return fd != 0 && unix.Fstat(fd, &st) == nil && st.Ino == ino
}

// TestRemovedContainerReleasesMountNamespace: a removed container is kept in
// the cache for late events, but its mount namespace reference is released as
// soon as it is removed. That reference would keep the container's mounts, and
// so its volumes, alive after the container is gone (see #71). The net
// namespace reference is kept until the container leaves the cache, and late
// events are still enriched by both namespace ids.
func TestRemovedContainerReleasesMountNamespace(t *testing.T) {
	cc := ContainerCollection{}
	f := &fakeTracerMapsUpdater{containers: make(map[string]*Container)}
	require.NoError(t, cc.Initialize(WithTracerCollection(f)))
	t.Cleanup(cc.Close)

	// The WithTracerCollection enricher opens the namespaces of the container's
	// pid; the test process stands in for the container.
	mntns, netns := nsInode(t, "mnt"), nsInode(t, "net")
	container := &Container{
		Runtime: RuntimeMetadata{
			BasicRuntimeMetadata: types.BasicRuntimeMetadata{
				RuntimeName:   types.RuntimeNameDocker,
				ContainerName: "removed",
				ContainerID:   "removed-id",
				ContainerPID:  uint32(os.Getpid()),
			},
		},
		Mntns: mntns,
		Netns: netns,
	}
	cc.AddContainer(container)
	require.Contains(t, f.containers, "removed-id")

	mntFd, netFd := container.mntNsFd, container.netNsFd
	require.True(t, holds(mntFd, mntns), "the enricher holds the mount namespace of a running container")
	require.True(t, holds(netFd, netns), "the enricher holds the net namespace of a running container")

	cc.RemoveContainer("removed-id")
	removedAt := time.Now()

	require.Eventually(t, func() bool { return !holds(mntFd, mntns) }, time.Second, 10*time.Millisecond,
		"the mount namespace of a removed container must be released right away, not when it leaves the cache")
	t.Logf("mount namespace released %v after the container was removed", time.Since(removedAt).Round(time.Millisecond))
	require.True(t, holds(netFd, netns), "the net namespace is kept while the container is in the cache")

	// late events are still enriched from the cache
	var byMntns types.CommonData
	cc.EnrichByMntNs(&byMntns, mntns)
	require.Equal(t, "removed-id", byMntns.Runtime.ContainerID)
	var byNetns types.CommonData
	cc.EnrichByNetNs(&byNetns, netns)
	require.Equal(t, "removed-id", byNetns.Runtime.ContainerID)

	// leaving the cache releases the net namespace too
	require.Eventually(t, func() bool { return !holds(netFd, netns) }, 10*time.Second, 50*time.Millisecond)
	t.Logf("net namespace released %v after the container was removed", time.Since(removedAt).Round(time.Millisecond))
}

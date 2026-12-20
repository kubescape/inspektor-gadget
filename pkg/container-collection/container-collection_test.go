// Copyright 2023 The Inspektor Gadget authors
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

//go:build linux

package containercollection

import (
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
	types "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

type fakeTracerMapsUpdater struct {
	containers map[string]*Container
}

var r *rand.Rand = rand.New(rand.NewSource(time.Now().UnixNano()))

func (f *fakeTracerMapsUpdater) TracerMapsUpdater() FuncNotify {
	return func(event PubSubEvent) {
		switch event.Type {
		case EventTypeAddContainer:
			f.containers[event.Container.Runtime.ContainerID] = event.Container
		case EventTypeRemoveContainer:
			delete(f.containers, event.Container.Runtime.ContainerID)
		}
	}
}

func BenchmarkCreateContainerCollection(b *testing.B) {
	b.ReportAllocs()

	for n := 0; n < b.N; n++ {
		cc := ContainerCollection{}
		cc.AddContainer(&Container{
			Runtime: RuntimeMetadata{
				BasicRuntimeMetadata: types.BasicRuntimeMetadata{
					ContainerID: fmt.Sprint(n),
				},
			},
			Mntns: uint64(n),
		})
	}
}

const (
	TestContainerCount = 10000
)

func BenchmarkLookupContainerByMntns(b *testing.B) {
	cc := ContainerCollection{}

	for n := 0; n < TestContainerCount; n++ {
		cc.AddContainer(&Container{
			Runtime: RuntimeMetadata{
				BasicRuntimeMetadata: types.BasicRuntimeMetadata{
					ContainerID: fmt.Sprint(n),
				},
			},
			Mntns: uint64(n),
		})
	}

	b.ResetTimer()

	for n := 0; n < b.N; n++ {
		mntnsID := uint64(r.Intn(TestContainerCount))
		container := cc.LookupContainerByMntns(mntnsID)
		if container == nil {
			b.Fatalf("there should be a container for mount namespace ID %d", mntnsID)
		}
	}
}

func BenchmarkLookupContainerByNetns(b *testing.B) {
	cc := ContainerCollection{}

	for n := 0; n < TestContainerCount; n++ {
		cc.AddContainer(&Container{
			Runtime: RuntimeMetadata{
				BasicRuntimeMetadata: types.BasicRuntimeMetadata{
					ContainerID: fmt.Sprint(n),
				},
			},
			Netns: uint64(n),
		})
	}

	b.ResetTimer()

	for n := 0; n < b.N; n++ {
		netnsID := uint64(r.Intn(TestContainerCount))
		container := cc.LookupContainersByNetns(netnsID)
		if len(container) == 0 {
			b.Fatalf("there should be a container for net namespace ID %d", netnsID)
		}
	}
}

func TestWithTracerCollection(t *testing.T) {
	t.Parallel()

	// We need root to create the runners that will act as containers on this test
	utils.RequireRoot(t)

	cc := ContainerCollection{}
	f := &fakeTracerMapsUpdater{containers: make(map[string]*Container)}

	err := cc.Initialize(WithTracerCollection(f))
	require.NoError(t, err, "Failed to initialize container collection")

	nContainers := 5

	// We have to use real runners here as the WithTracerCollection() will drop the enricher if
	// this doesn't have a valid PID
	runners := make([]*utils.Runner, nContainers)
	containers := make([]*Container, nContainers)

	for i := 0; i < nContainers; i++ {
		runner, err := utils.NewRunner(nil)
		require.NoError(t, err, "Creating runner")
		t.Cleanup(runner.Close)

		runners[i] = runner

		containers[i] = &Container{
			Runtime: RuntimeMetadata{
				BasicRuntimeMetadata: types.BasicRuntimeMetadata{
					RuntimeName:   types.RuntimeNameDocker,
					ContainerName: fmt.Sprintf("name%d", i),
					ContainerID:   fmt.Sprintf("id%d", i),
					ContainerPID:  uint32(runner.Info.Pid),
				},
			},
			Mntns: runner.Info.MountNsID,
			Netns: runner.Info.NetworkNsID,
			K8s: K8sMetadata{
				BasicK8sMetadata: types.BasicK8sMetadata{
					ContainerName: fmt.Sprintf("name%d", i),
					Namespace:     fmt.Sprintf("namespace%d", i),
					PodName:       fmt.Sprintf("pod%d", i),
				},
			},
		}
		cc.AddContainer(containers[i])
	}

	require.Equal(t, nContainers, len(f.containers), "number of containers should be equal")

	verifyEnrichByMntNs := func() {
		for i := 0; i < nContainers; i++ {
			ev := types.CommonData{}
			expected := types.CommonData{
				Runtime: types.BasicRuntimeMetadata{
					RuntimeName:   containers[i].Runtime.RuntimeName,
					ContainerName: containers[i].Runtime.ContainerName,
					ContainerID:   containers[i].Runtime.ContainerID,
				},
				K8s: types.K8sMetadata{
					BasicK8sMetadata: types.BasicK8sMetadata{
						Namespace:     containers[i].K8s.Namespace,
						PodName:       containers[i].K8s.PodName,
						ContainerName: containers[i].K8s.ContainerName,
					},
				},
			}

			cc.EnrichByMntNs(&ev, containers[i].Mntns)

			require.Equal(t, expected, ev, "events should be equal")
		}
	}

	verifyEnrichByNetNs := func() {
		for i := 0; i < nContainers; i++ {
			ev := types.CommonData{}
			expected := types.CommonData{
				Runtime: types.BasicRuntimeMetadata{
					RuntimeName:   containers[i].Runtime.RuntimeName,
					ContainerName: containers[i].Runtime.ContainerName,
					ContainerID:   containers[i].Runtime.ContainerID,
				},
				K8s: types.K8sMetadata{
					BasicK8sMetadata: types.BasicK8sMetadata{
						Namespace:     containers[i].K8s.Namespace,
						PodName:       containers[i].K8s.PodName,
						ContainerName: containers[i].K8s.ContainerName,
					},
				},
			}

			cc.EnrichByNetNs(&ev, containers[i].Netns)

			require.Equal(t, expected, ev, "events should be equal")
		}
	}

	// Enrich by should work
	verifyEnrichByMntNs()
	verifyEnrichByNetNs()

	cc.RemoveContainer(containers[0].Runtime.ContainerID)

	// Pubsub events should be triggered immediately after container removal
	require.Equal(t, nContainers-1, len(f.containers), "number of containers should be equal")

	time.Sleep(1 * time.Second)

	// Enrich should work 1 second after removing container
	verifyEnrichByMntNs()
	verifyEnrichByNetNs()

	time.Sleep(6 * time.Second)

	// Enrich should **not** work after removing container more than 6 seconds ago
	ev := types.CommonData{}
	expected := types.CommonData{}
	cc.EnrichByMntNs(&ev, containers[0].Mntns)
	require.Equal(t, expected, ev, "events should be equal")

	// This is in a separated line to understand who is causing the issue.
	cc.EnrichByNetNs(&ev, containers[0].Netns)
	require.Equal(t, expected, ev, "events should be equal")
}

// withInitialContainer is a test-only option that seeds initialContainers
// directly, the same slot WithContainerRuntimeEnrichment/WithPodInformer
// populate in production -- without needing a real container runtime.
func withInitialContainer(c *Container) ContainerCollectionOption {
	return func(cc *ContainerCollection) error {
		cc.initialContainers = append(cc.initialContainers, c)
		return nil
	}
}

// TestSettledAtDiscovery pins the safety-critical asymmetry the field exists
// for: a container seeded as "initial" (i.e. already running before this
// process started watching, so its pid is the settled entrypoint, not a
// runtime shim) must report SettledAtDiscovery() == true once stored, and a
// container added directly via AddContainer -- the fanotify discovery
// shape, whose pid is still the shim at add-time -- must report false. A
// regression here means an offset-resolving uprobe gadget could attach to
// the container runtime itself instead of the container's own binary.
func TestSettledAtDiscovery(t *testing.T) {
	t.Parallel()

	initial := &Container{
		Runtime: RuntimeMetadata{
			BasicRuntimeMetadata: types.BasicRuntimeMetadata{
				ContainerID: "initial-container",
			},
		},
	}
	cc := ContainerCollection{}
	err := cc.Initialize(withInitialContainer(initial))
	require.NoError(t, err, "Failed to initialize container collection")

	stored := cc.GetContainer("initial-container")
	require.NotNil(t, stored, "initial container should be stored")
	require.True(t, stored.SettledAtDiscovery(),
		"a container seeded before Initialize must be marked settled at discovery")

	fresh := &Container{
		Runtime: RuntimeMetadata{
			BasicRuntimeMetadata: types.BasicRuntimeMetadata{
				ContainerID: "fresh-container",
			},
		},
	}
	cc.AddContainer(fresh)
	require.False(t, fresh.SettledAtDiscovery(),
		"a container added directly (the fanotify discovery shape) must NOT be marked settled -- its pid may still be the runtime shim")
}

// nestedResolveStub resolves through a fixed chain of mount namespaces, the
// way nestedcontainers.Resolve does through the map of the tracker.
func nestedResolveStub(parents map[uint64]uint64) func(uint64, func(uint64) bool) (uint64, bool) {
	return func(mntns uint64, known func(uint64) bool) (uint64, bool) {
		for i := 0; i < 4; i++ {
			parent, ok := parents[mntns]
			if !ok {
				return 0, false
			}
			if known(parent) {
				return parent, true
			}
			mntns = parent
		}
		return 0, false
	}
}

func newNestedTestCollection(t *testing.T) *ContainerCollection {
	cc := &ContainerCollection{}
	require.NoError(t, cc.Initialize())
	t.Cleanup(cc.Close)
	// 9000 was created from the outer container, 9100 from 9000. 9500 was
	// created from a namespace that is no container of the collection.
	cc.nestedResolve = nestedResolveStub(map[uint64]uint64{9000: 8000, 9100: 9000, 9500: 7000})
	cc.AddContainer(&Container{
		Runtime: RuntimeMetadata{
			BasicRuntimeMetadata: types.BasicRuntimeMetadata{
				ContainerID:   "outer-id",
				ContainerName: "outer",
			},
		},
		K8s: K8sMetadata{
			BasicK8sMetadata: types.BasicK8sMetadata{
				Namespace:     "ns",
				PodName:       "pod",
				ContainerName: "outer",
			},
		},
		Mntns: 8000,
	})
	return cc
}

func TestEnrichNestedMntns(t *testing.T) {
	cc := newNestedTestCollection(t)

	for _, nested := range []uint64{9000, 9100} {
		var ev types.CommonData
		cc.EnrichByMntNs(&ev, nested)
		require.Equal(t, "outer", ev.Runtime.ContainerName)
		require.Equal(t, "outer-id", ev.Runtime.ContainerID)
		require.Equal(t, "pod", ev.K8s.PodName)
		require.Equal(t, "ns", ev.K8s.Namespace)

		outer := cc.LookupContainerByNestedMntns(nested)
		require.NotNil(t, outer)
		require.Equal(t, "outer-id", outer.Runtime.ContainerID)

		// The plain lookup must not know the nested namespace: its callers
		// act on the container itself (exec notifications, attaching).
		require.Nil(t, cc.LookupContainerByMntns(nested))
	}

	// Not below a container of the collection, and not known at all.
	for _, other := range []uint64{9500, 9999} {
		var ev types.CommonData
		cc.EnrichByMntNs(&ev, other)
		require.Empty(t, ev.Runtime.ContainerName)
		require.Nil(t, cc.LookupContainerByNestedMntns(other))
	}

	// The container itself is not its own nested namespace.
	require.Nil(t, cc.LookupContainerByNestedMntns(8000))

	// Without a cache of removed containers, the nested namespace resolves
	// to nothing once the outer container is gone.
	cc.RemoveContainer("outer-id")
	require.Nil(t, cc.LookupContainerByNestedMntns(9000))
	var ev types.CommonData
	cc.EnrichByMntNs(&ev, 9000)
	require.Empty(t, ev.Runtime.ContainerName)
}

// TestEnrichNestedMntnsRemovedContainer: a removed container stays in the
// cache for late events, and holds its mount namespace until it leaves the
// cache. The late events of its nested containers are enriched like its own.
func TestEnrichNestedMntnsRemovedContainer(t *testing.T) {
	cc := newNestedTestCollection(t)
	cc.cachedContainers = &sync.Map{}

	cc.RemoveContainer("outer-id")
	require.Nil(t, cc.LookupContainerByMntns(8000))

	for _, nested := range []uint64{9000, 9100} {
		var ev types.CommonData
		cc.EnrichByMntNs(&ev, nested)
		require.Equal(t, "outer-id", ev.Runtime.ContainerID)

		event := &nestedTestEvent{mntns: nested}
		require.True(t, cc.EnrichEventByMntNs(event))
		require.Equal(t, "outer-id", event.container.Runtime.ContainerID)
	}

	var ev types.CommonData
	cc.EnrichByMntNs(&ev, 9500)
	require.Empty(t, ev.Runtime.ContainerName)
}

type nestedTestEvent struct {
	mntns     uint64
	container *Container
}

func (e *nestedTestEvent) SetNode(string)                         {}
func (e *nestedTestEvent) SetPodMetadata(types.Container)         {}
func (e *nestedTestEvent) GetMountNSID() uint64                   { return e.mntns }
func (e *nestedTestEvent) SetContainerMetadata(c types.Container) { e.container, _ = c.(*Container) }

func TestEnrichEventByNestedMntns(t *testing.T) {
	cc := newNestedTestCollection(t)

	ev := &nestedTestEvent{mntns: 9100}
	require.True(t, cc.EnrichEventByMntNs(ev))
	require.NotNil(t, ev.container)
	require.Equal(t, "outer-id", ev.container.Runtime.ContainerID)

	ev = &nestedTestEvent{mntns: 9999}
	require.False(t, cc.EnrichEventByMntNs(ev))
}

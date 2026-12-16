// Copyright 2019-2023 The Inspektor Gadget authors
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

// Package containercollection provides the ContainerCollection struct to keep
// track of the set of running containers and primitives to query that set with
// various criteria.
//
// It is used by the kube manager operator to keep track of containers part of
// Kubernetes pods and by local manager to keep track of containers on a Linux
// system (no matter they were created through Kubernetes or not).
package containercollection

import (
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/nestedcontainers"
	eventtypes "github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

// ContainerCollection holds a set of containers. It can be embedded as an
// anonymous struct to help other structs implement the ContainerResolver
// interface. For this reason, some methods are namespaced with 'Container' to
// make this clear.
type ContainerCollection struct {
	mu sync.Mutex

	// Keys:   containerID string
	// Values: container   Container
	containers sync.Map

	// Containers being removed remain available for callback lookups, but must
	// not enter a new subscription's snapshot after deletion was published.
	// Keyed by ID so another RemoveContainer can wait even after the primary
	// lookup has been deleted but before namespace lookup cleanup finishes.
	removing sync.Map // keys: container ID; values: *containerRemoval

	// Keys:   MntNsID     string
	// Values: container   Container
	containersByMntNs sync.Map

	// Keys:   NetNsID     string
	// Values: container   Container
	containersByNetNs sync.Map

	// nestedResolve finds the first known ancestor of a mount namespace that
	// was created inside a container. nil means nestedcontainers.Resolve.
	// Tests replace it.
	nestedResolve func(mntns uint64, known func(uint64) bool) (uint64, bool)

	// Saves containers for "cacheDelay" to be able to enrich events after the container is
	// removed. This is enabled by using WithTracerCollection().
	cachedContainers *sync.Map
	cacheDelay       time.Duration

	// subs contains a list of subscribers of container events
	pubsub *GadgetPubSub

	// containerEnrichers are functions that automatically add metadata
	// upon AddContainer. The functions return true on success or false if
	// the container is meant to be dropped.
	containerEnrichers []func(container *Container) (ok bool)

	// initialContainers is used during the initialization process to
	// gather initial containers and then call the enrichers
	initialContainers []*Container

	// nodeName is used by the Enrich() function
	nodeName string

	// initialized tells if Initialize() has been called.
	initialized bool

	// closed tells if Close() has been called.
	closed bool
	done   chan struct{}

	// functions to be called on Close()
	cleanUpFuncs []func()

	// disableContainerRuntimeWarnings is used to disable warnings about container runtimes.
	disableContainerRuntimeWarnings bool

	// kubeconfigPath is the path to the kubeconfig file, or empty for in-cluster config.
	// Some options like WithPodInformer will use it.
	kubeconfigPath string
}

type containerRemoval struct {
	container *Container
	done      chan struct{}
}

// ContainerCollectionOption are options to pass to
// Initialize using the functional option code pattern.
type ContainerCollectionOption func(*ContainerCollection) error

// Initialize initializes a ContainerCollection. It is
// useful when ContainerCollection is embedded as an anonymous struct because
// we don't use a contructor in that case.
func (cc *ContainerCollection) Initialize(options ...ContainerCollectionOption) error {
	cc.done = make(chan struct{})

	if cc.initialized {
		panic("Initialize already called")
	}

	// Call functional options. This might fetch initial containers.
	for _, o := range options {
		err := o(cc)
		if err != nil {
			return err
		}
	}

	// Consume initial containers that might have been fetched by
	// functional options. This is done after all functional options have
	// been called, so that cc.containerEnrichers is fully set up.
	//
	// This is the ONLY place settledAtDiscovery may be set true: every
	// initial container was already running (and had already execve'd its
	// entrypoint) before we started watching, unlike a fanotify-discovered
	// container, whose pid is still the runc shim at the moment it is added.
	// See the field's doc comment in containers.go for why getting this wrong
	// is a safety issue, not just a missed optimisation.
	for _, container := range cc.initialContainers {
		container.settledAtDiscovery = true
		cc.AddContainer(container)
	}
	cc.initialContainers = nil

	cc.initialized = true
	return nil
}

// GetContainer looks up a container by the container id and return it if
// found, or return nil if not found.
func (cc *ContainerCollection) GetContainer(id string) *Container {
	v, ok := cc.containers.Load(id)
	if !ok {
		return nil
	}
	container := v.(*Container)
	return container
}

// RemoveContainer removes a container from the collection, but only after
// notifying all the subscribers and cleaning up its lookup entries. Concurrent
// removals of the same container wait for that work to finish. A removal
// subscriber must not synchronously call RemoveContainer for the same ID:
// Publish waits for subscribers, so that call would wait for itself.
func (cc *ContainerCollection) RemoveContainer(id string) {
	cc.mu.Lock()
	v, loaded := cc.containers.Load(id)
	if inFlight, removing := cc.removing.Load(id); removing {
		cc.mu.Unlock()
		<-inFlight.(*containerRemoval).done
		// This call observed the old instance; never roll forward to a new one.
		return
	}
	if !loaded || cc.closed {
		cc.mu.Unlock()
		return
	}
	container := v.(*Container)
	removal := &containerRemoval{container: container, done: make(chan struct{})}
	cc.removing.Store(id, removal)
	cc.mu.Unlock()

	// Callbacks may perform lookups, so do not hold cc.mu while notifying them.
	if cc.pubsub != nil {
		cc.pubsub.Publish(EventTypeRemoveContainer, container)
	}

	cc.mu.Lock()
	cc.removeContainer(id, container)
	close(removal.done)
	cc.removing.Delete(id)
	cc.mu.Unlock()
}

func (cc *ContainerCollection) removeContainer(id string, container *Container) {
	// Save the container in the cache as enrichers might need the container some time after it
	// has been removed.
	if cc.cachedContainers != nil {
		if cc.closed {
			// Close already drained the cache; do not leave this container in
			// a cache whose cleanup goroutine has stopped.
			container.close()
		} else {
			// The cache only needs the container's metadata. Keeping its mount
			// namespace alive would keep its volumes mounted after the
			// container is gone.
			container.releaseMntNs()
			container.deletionTimestamp = time.Now()
			cc.cachedContainers.Store(id, container)
		}
	}

	// Remove the container from the collection after publishing the event as
	// subscribers might need to use the different collection's lookups during
	// the notification handler, and they expect the container to still be
	// present.
	cc.containers.Delete(id)

	// Remove from MntNs lookup
	mntNsContainer, ok := cc.containersByMntNs.Load(container.Mntns)
	if !ok || mntNsContainer.(*Container) != container {
		log.Warn("container not found or mismatch in mntns lookup map")
	} else {
		cc.containersByMntNs.Delete(container.Mntns)
	}

	// Remove from NetNs lookup; arrays should be immutable, so recreate them
	netNsContainers, ok := cc.containersByNetNs.Load(container.Netns)
	if !ok {
		log.Warn("container netns not found in netns lookup map")
		return
	}

	found := false
	netNsContainersArr := netNsContainers.([]*Container)
	newNetNsContainers := make([]*Container, 0, len(netNsContainersArr)-1)
	for _, netNsContainer := range netNsContainersArr {
		if netNsContainer == container {
			found = true
			continue
		}
		newNetNsContainers = append(newNetNsContainers, netNsContainer)
	}
	if !found {
		log.Warn("container not found in netns lookup array")
	}

	if len(newNetNsContainers) > 0 {
		cc.containersByNetNs.Store(container.Netns, newNetNsContainers)
	} else {
		// clean up empty entries
		cc.containersByNetNs.Delete(container.Netns)
	}
}

// AddContainer adds a container to the collection.
func (cc *ContainerCollection) AddContainer(container *Container) {
	if err := eventtypes.ValidateContainerID(container.Runtime.ContainerID); err != nil {
		log.Warnf("container collection: ignoring container with invalid ID: %s", err)
		container.close()
		return
	}

	for _, enricher := range cc.containerEnrichers {
		ok := enricher(container)
		// Enrichers can decide to drop a container
		if !ok {
			container.close()
			return
		}
	}

	cc.mu.Lock()
	if cc.closed {
		cc.mu.Unlock()
		container.close()
		return
	}
	existing, loaded := cc.containers.LoadOrStore(container.Runtime.ContainerID, container)
	if loaded {
		cc.mu.Unlock()
		// Another discovery source already added this container ID; this one
		// is discarded. Release the ns fds the WithTracerCollection enricher
		// may have opened on it above, or they leak for the container's
		// lifetime -- container.close() on the WINNING container (closed via
		// RemoveContainer) never touches this one.
		container.close()
		if container.OciConfig != "" && existing.(*Container).OciConfig == "" {
			// Surfaced at Warn rather than silently dropped: a discarded
			// duplicate that carried OCI config data the stored container
			// lacks is exactly the shape of bug that cost a full deployment
			// cycle to diagnose once already. This does not merge the data in
			// -- Container has no mutex and is read concurrently by every
			// subscriber, so mutating the stored object here would be a data
			// race - it only makes the discard observable.
			log.Warnf("container-collection: discarding a second add for container %s with non-empty OciConfig; the already-stored container has none",
				container.Runtime.ContainerID)
		}
		return
	}
	cc.containersByMntNs.Store(container.Mntns, container)
	arr, ok := cc.containersByNetNs.Load(container.Netns)
	var newContainerArr []*Container
	if ok {
		newContainerArr = append(newContainerArr, arr.([]*Container)...)
	}
	newContainerArr = append(newContainerArr, container)
	cc.containersByNetNs.Store(container.Netns, newContainerArr)
	cc.mu.Unlock()

	if cc.pubsub != nil {
		cc.pubsub.Publish(EventTypeAddContainer, container)
	}
}

// LookupMntnsByContainer returns the mount namespace inode of the container
// specified in arguments or zero if not found
func (cc *ContainerCollection) LookupMntnsByContainer(namespace, pod, container string) (mntns uint64) {
	cc.containers.Range(func(key, value interface{}) bool {
		c := value.(*Container)
		if namespace == c.K8s.Namespace && pod == c.K8s.PodName && container == c.K8s.ContainerName {
			mntns = c.Mntns
			// container found, stop iterating
			return false
		}
		return true
	})
	return
}

func lookupContainerByMntns(m *sync.Map, mntnsid uint64) *Container {
	var container *Container

	m.Range(func(key, value interface{}) bool {
		c := value.(*Container)
		if c.Mntns == mntnsid {
			container = c
			// container found, stop iterating
			return false
		}
		return true
	})
	return container
}

// LookupContainerByMntns returns a container by its mount namespace
// inode id. If not found nil is returned.
func (cc *ContainerCollection) LookupContainerByMntns(mntnsid uint64) *Container {
	container, ok := cc.containersByMntNs.Load(mntnsid)
	if !ok {
		return nil
	}
	return container.(*Container)
}

// LookupContainerByNestedMntns returns the container inside which the mount
// namespace mntnsid was created, directly or through other namespaces (a
// nested container, see pkg/nestedcontainers). It returns nil when mntnsid is
// the mount namespace of a container itself, when it was not created inside a
// container of the collection, or when the tracker of nested containers does
// not run.
//
// A container that was removed is still found while it is kept for late
// events (WithTracerCollection). It no longer holds its mount namespace then,
// so the id can be reused; a live container that has it is found first.
//
// It is kept apart from LookupContainerByMntns, whose callers act on the
// container that owns the namespace.
func (cc *ContainerCollection) LookupContainerByNestedMntns(mntnsid uint64) *Container {
	resolve := cc.nestedResolve
	if resolve == nil {
		resolve = nestedcontainers.Resolve
	}
	lookup := func(m uint64) *Container {
		if c := cc.LookupContainerByMntns(m); c != nil {
			return c
		}
		if cc.cachedContainers != nil {
			return lookupContainerByMntns(cc.cachedContainers, m)
		}
		return nil
	}
	// The last namespace resolve asked about and got true for is the one
	// it returns: the container is kept from that call, so it is not looked
	// up a second time.
	var found *Container
	_, ok := resolve(mntnsid, func(m uint64) bool {
		c := lookup(m)
		if c != nil {
			found = c
		}
		return c != nil
	})
	if !ok {
		return nil
	}
	return found
}

// LookupContainersByNetns returns a slice of containers that run in a given
// network namespace. Or an empty slice if there are no containers running in
// that network namespace.
func (cc *ContainerCollection) LookupContainersByNetns(netnsid uint64) []*Container {
	containers, ok := cc.containersByNetNs.Load(netnsid)
	if !ok {
		return nil
	}
	return containers.([]*Container)
}

func lookupContainersByNetns(m *sync.Map, netnsid uint64) (containers []*Container) {
	m.Range(func(key, value interface{}) bool {
		c := value.(*Container)
		if c.Netns == netnsid {
			containers = append(containers, c)
		}
		return true
	})
	return containers
}

// LookupMntnsByPod returns the mount namespace inodes of all containers
// belonging to the pod specified in arguments, indexed by the name of the
// containers or an empty map if not found
func (cc *ContainerCollection) LookupMntnsByPod(namespace, pod string) map[string]uint64 {
	ret := make(map[string]uint64)
	cc.containers.Range(func(key, value interface{}) bool {
		c := value.(*Container)
		if namespace == c.K8s.Namespace && pod == c.K8s.PodName {
			ret[c.K8s.ContainerName] = c.Mntns
		}
		return true
	})
	return ret
}

// LookupPIDByContainer returns the PID of the container
// specified in arguments or zero if not found
func (cc *ContainerCollection) LookupPIDByContainer(namespace, pod, container string) (pid uint32) {
	cc.containers.Range(func(key, value interface{}) bool {
		c := value.(*Container)
		if namespace == c.K8s.Namespace && pod == c.K8s.PodName && container == c.K8s.ContainerName {
			pid = c.Runtime.ContainerPID
			// container found, stop iterating
			return false
		}
		return true
	})
	return
}

// LookupPIDByPod returns the PID of all containers belonging to
// the pod specified in arguments, indexed by the name of the
// containers or an empty map if not found
func (cc *ContainerCollection) LookupPIDByPod(namespace, pod string) map[string]uint32 {
	ret := make(map[string]uint32)
	cc.containers.Range(func(key, value interface{}) bool {
		c := value.(*Container)
		if namespace == c.K8s.Namespace && pod == c.K8s.PodName {
			ret[c.K8s.ContainerName] = c.Runtime.ContainerPID
		}
		return true
	})
	return ret
}

// LookupOwnerReferenceByMntns returns a pointer to the owner reference of the
// container identified by the mount namespace, or nil if not found
func (cc *ContainerCollection) LookupOwnerReferenceByMntns(mntns uint64) *metav1.OwnerReference {
	var ownerRef *metav1.OwnerReference
	var err error
	cc.containers.Range(func(key, value interface{}) bool {
		c := value.(*Container)
		if mntns == c.Mntns {
			ownerRef, err = c.GetOwnerReference(cc.kubeconfigPath)
			if err != nil {
				log.Warnf("Failed to get owner reference of %s/%s/%s: %s",
					c.K8s.Namespace, c.K8s.PodName, c.K8s.ContainerName, err)
			}
			// container found, stop iterating
			return false
		}
		return true
	})
	return ownerRef
}

// GetContainersBySelector returns a slice of containers that match
// the selector or an empty slice if there are not matches
func (cc *ContainerCollection) GetContainersBySelector(
	containerSelector *ContainerSelector,
) []*Container {
	selectedContainers := []*Container{}
	cc.containers.Range(func(key, value interface{}) bool {
		c := value.(*Container)
		if ContainerSelectorMatches(containerSelector, c) {
			selectedContainers = append(selectedContainers, c)
		}
		return true
	})
	return selectedContainers
}

// ContainerLen returns how many containers are stored in the collection.
func (cc *ContainerCollection) ContainerLen() (count int) {
	cc.containers.Range(func(key, value interface{}) bool {
		count++
		return true
	})
	return
}

// ContainerRange iterates over the containers of the collection and calls the
// callback function for each of them.
func (cc *ContainerCollection) ContainerRange(f func(*Container)) {
	cc.containers.Range(func(key, value interface{}) bool {
		c := value.(*Container)
		f(c)
		return true
	})
}

// ContainerRangeWithSelector iterates over the containers of the collection
// and calls the callback function for each of those that matches the container
// selector.
func (cc *ContainerCollection) ContainerRangeWithSelector(
	containerSelector *ContainerSelector,
	f func(*Container),
) {
	cc.containers.Range(func(key, value interface{}) bool {
		c := value.(*Container)
		if ContainerSelectorMatches(containerSelector, c) {
			f(c)
		}
		return true
	})
}

func (cc *ContainerCollection) EnrichNode(event *eventtypes.CommonData) {
	event.K8s.Node = cc.nodeName
}

func (cc *ContainerCollection) EnrichByMntNs(event *eventtypes.CommonData, mountnsid uint64) {
	event.K8s.Node = cc.nodeName

	container := cc.LookupContainerByMntns(mountnsid)
	if container == nil && cc.cachedContainers != nil {
		container = lookupContainerByMntns(cc.cachedContainers, mountnsid)
	}
	if container == nil {
		container = cc.LookupContainerByNestedMntns(mountnsid)
	}

	if container != nil {
		event.K8s.ContainerName = container.K8s.ContainerName
		event.K8s.PodName = container.K8s.PodName
		event.K8s.PodLabels = container.K8s.PodLabels
		event.K8s.Namespace = container.K8s.Namespace

		event.Runtime.RuntimeName = container.Runtime.RuntimeName
		event.Runtime.ContainerName = container.Runtime.ContainerName
		event.Runtime.ContainerID = container.Runtime.ContainerID
		event.Runtime.ContainerImageName = container.Runtime.ContainerImageName
		event.Runtime.ContainerImageDigest = container.Runtime.ContainerImageDigest
	}
}

func (cc *ContainerCollection) EnrichByNetNs(event *eventtypes.CommonData, netnsid uint64) {
	event.K8s.Node = cc.nodeName

	containers := cc.LookupContainersByNetns(netnsid)
	if len(containers) == 0 && cc.cachedContainers != nil {
		containers = lookupContainersByNetns(cc.cachedContainers, netnsid)
	}
	if len(containers) == 0 {
		return
	}
	if containers[0].HostNetwork {
		event.K8s.HostNetwork = true
		return
	}

	if len(containers) == 1 {
		event.K8s.ContainerName = containers[0].K8s.ContainerName
		event.K8s.PodName = containers[0].K8s.PodName
		event.K8s.PodLabels = containers[0].K8s.PodLabels
		event.K8s.Namespace = containers[0].K8s.Namespace

		event.Runtime.RuntimeName = containers[0].Runtime.RuntimeName
		event.Runtime.ContainerName = containers[0].Runtime.ContainerName
		event.Runtime.ContainerID = containers[0].Runtime.ContainerID
		event.Runtime.ContainerImageName = containers[0].Runtime.ContainerImageName
		event.Runtime.ContainerImageDigest = containers[0].Runtime.ContainerImageDigest
		return
	}
	if containers[0].K8s.PodName != "" && containers[0].K8s.Namespace != "" {
		// Kubernetes containers within the same pod.
		event.K8s.PodName = containers[0].K8s.PodName
		event.K8s.PodLabels = containers[0].K8s.PodLabels
		event.K8s.Namespace = containers[0].K8s.Namespace

		// All containers in the same pod share the same container runtime
		event.Runtime.RuntimeName = containers[0].Runtime.RuntimeName
	}
	// else {
	// 	TODO: Non-Kubernetes containers sharing the same network namespace.
	// 	What should we do here?
	// }
}

// Subscribe returns the list of existing containers and registers a callback
// for notifications about additions and deletions of containers. A removal
// callback must not synchronously call RemoveContainer for the same ID;
// callbacks for other IDs and asynchronous same-ID calls are supported.
func (cc *ContainerCollection) Subscribe(key interface{}, selector ContainerSelector, f FuncNotify) []*Container {
	if cc.pubsub == nil {
		panic("ContainerCollection's pubsub uninitialized")
	}
	ret := []*Container{}
	cc.pubsub.Subscribe(key, func(event PubSubEvent) {
		// PRECREATE events cannot be filtered since they are not enriched yet.
		if event.Type == EventTypePreCreateContainer || ContainerSelectorMatches(&selector, event.Container) {
			f(event)
		}
	}, func() {
		// Fetch the list of containers inside pubsub.Subscribe() to
		// guarantee that no new container event will be published at
		// the same time. Hold cc.mu to keep primary lookup changes and
		// removal-state changes atomic with this snapshot.
		cc.mu.Lock()
		defer cc.mu.Unlock()
		cc.ContainerRangeWithSelector(&selector, func(c *Container) {
			inFlight, removing := cc.removing.Load(c.Runtime.ContainerID)
			if !removing || inFlight.(*containerRemoval).container != c {
				ret = append(ret, c)
			}
		})
	})
	return ret
}

// Unsubscribe undoes a previous call to Subscribe
func (cc *ContainerCollection) Unsubscribe(key interface{}) {
	if cc.pubsub == nil {
		panic("ContainerCollection's pubsub uninitialized")
	}
	cc.pubsub.Unsubscribe(key)
}

// Close stops discovery and clears live container lookups. Removals already
// notifying subscribers finish independently and clear their own lookups.
func (cc *ContainerCollection) Close() {
	cc.mu.Lock()
	if !cc.initialized || cc.closed {
		cc.mu.Unlock()
		panic("ContainerCollection is not initialized or has been closed")
	}

	// TODO: it's not clear if we want/can allow to re-initialize
	// this instance yet, so we don't set cc.initialized = false.
	cc.closed = true
	close(cc.done)
	cc.mu.Unlock()

	// Cleanup functions may join goroutines whose callbacks enter Subscribe,
	// AddContainer, or RemoveContainer. Never hold cc.mu while joining them.
	for _, f := range cc.cleanUpFuncs {
		f()
	}

	cc.mu.Lock()
	defer cc.mu.Unlock()
	// Preserve entries for removals already notifying subscribers; their
	// callbacks may still need every lookup. Those removals finish cleanup
	// themselves after Close releases cc.mu.
	removing := make(map[*Container]bool)
	cc.removing.Range(func(_, value interface{}) bool {
		removing[value.(*containerRemoval).container] = true
		return true
	})
	// Close the remaining live containers without publishing remove events.
	cc.containers.Range(func(key, value interface{}) bool {
		c := value.(*Container)
		if !removing[c] {
			c.close()
			cc.containers.Delete(key)
		}
		return true
	})
	cc.containersByMntNs.Range(func(key, value interface{}) bool {
		if !removing[value.(*Container)] {
			cc.containersByMntNs.Delete(key)
		}
		return true
	})
	cc.containersByNetNs.Range(func(key, value interface{}) bool {
		var remaining []*Container
		for _, c := range value.([]*Container) {
			if removing[c] {
				remaining = append(remaining, c)
			}
		}
		if len(remaining) == 0 {
			cc.containersByNetNs.Delete(key)
		} else {
			cc.containersByNetNs.Store(key, remaining)
		}
		return true
	})
}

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

// Package containerdef defines the Container type, its metadata and selectors,
// and the container pubsub. The public names are re-exported by
// pkg/container-collection/containertypes, which imports no Kubernetes client
// or ECS code, and by pkg/container-collection.
//
// The functions in this file read and write the Container fields that only the
// container collection may touch. They are functions rather than methods so
// that this package being internal keeps them out of reach of every other
// importer of the Container type.
package containerdef

import (
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ownerReferenceLookup is set by pkg/container-collection, see
// SetOwnerReferenceLookup.
var ownerReferenceLookup func(c *Container, kubeconfigPath string) error

// SetOwnerReferenceLookup registers the function Container.GetOwnerReference
// calls when the owner reference is not cached yet. The function stores what it
// finds with SetOwnerReference.
func SetOwnerReferenceLookup(f func(c *Container, kubeconfigPath string) error) {
	ownerReferenceLookup = f
}

// OwnerReference returns the cached owner reference of c, or nil.
func OwnerReference(c *Container) *metav1.OwnerReference {
	return c.K8s.ownerReference
}

// SetOwnerReference caches the owner reference of c.
func SetOwnerReference(c *Container, ref *metav1.OwnerReference) {
	c.K8s.ownerReference = ref
}

// MarkSettledAtDiscovery makes c.SettledAtDiscovery() report true. Only the
// initialContainers drain of ContainerCollection.Initialize may call it, see
// the settledAtDiscovery field doc.
func MarkSettledAtDiscovery(c *Container) {
	c.settledAtDiscovery = true
}

// Close releases the namespace file descriptors c holds.
func Close(c *Container) {
	c.close()
}

// DeletionTimestamp returns when c was removed from a collection that caches
// removed containers.
func DeletionTimestamp(c *Container) time.Time {
	return c.deletionTimestamp
}

// SetDeletionTimestamp records when c was removed.
func SetDeletionTimestamp(c *Container, t time.Time) {
	c.deletionTimestamp = t
}

// MntNsFd returns the mount namespace file descriptor c holds, or 0.
func MntNsFd(c *Container) int {
	return c.mntNsFd
}

// SetMntNsFd stores the mount namespace file descriptor of c.
func SetMntNsFd(c *Container, fd int) {
	c.mntNsFd = fd
}

// NetNsFd returns the network namespace file descriptor c holds, or 0.
func NetNsFd(c *Container) int {
	return c.netNsFd
}

// SetNetNsFd stores the network namespace file descriptor of c.
func SetNetNsFd(c *Container, fd int) {
	c.netNsFd = fd
}

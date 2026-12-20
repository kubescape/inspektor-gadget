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

//go:build linux

package containercollection

import (
	"github.com/inspektor-gadget/inspektor-gadget/pkg/nestedcontainers"
)

// LookupContainerByNestedMntns returns the container inside which the mount
// namespace mntnsid was created, directly or through other namespaces (a
// nested container, see pkg/nestedcontainers). It returns nil when mntnsid is
// the mount namespace of a container itself, when it was not created inside a
// container of the collection, or when the tracker of nested containers does
// not run.
//
// A container that was removed is still found while it is kept for late
// events (WithTracerCollection): it holds its mount namespace until then, so
// the id cannot belong to another container yet.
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

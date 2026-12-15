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

//go:build !linux

package containercollection

import (
	"errors"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ErrNotSupported is returned by the functions that need Linux features
// (container runtimes, namespaces, cgroups, Kubernetes enrichment).
var ErrNotSupported = errors.New("containercollection: not supported on this platform")

// close releases the resources of the container. On non-Linux platforms the
// container holds no namespace file descriptors, so there is nothing to do.
func (c *Container) close() {}

// GetOwnerReference returns the owner reference of the container if it was
// already set. The lazy enrichment through the Kubernetes API is not
// available on non-Linux platforms.
func (c *Container) GetOwnerReference(kubeconfigPath string) (*metav1.OwnerReference, error) {
	if c.K8s.ownerReference != nil {
		return c.K8s.ownerReference, nil
	}
	return nil, ErrNotSupported
}

// LookupContainerByNestedMntns always returns nil on non-Linux platforms:
// nested containers are tracked through Linux mount namespaces.
func (cc *ContainerCollection) LookupContainerByNestedMntns(mntnsid uint64) *Container {
	return nil
}

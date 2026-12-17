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

// Package containertypes is the Container type of the container collection,
// with its metadata, selectors and pubsub, without the collection itself. It
// does not import the Kubernetes client, the ECS SDK or the container runtime
// clients, so code that only handles containers can use it without linking
// them in. pkg/container-collection re-exports the same names.
//
// Container.GetOwnerReference needs pkg/container-collection to be linked in to
// query the Kubernetes API; without it, it only returns a cached owner
// reference.
package containertypes

import (
	"github.com/inspektor-gadget/inspektor-gadget/pkg/columns"
	containerdef "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection/internal/containerdef"
)

type (
	Container         = containerdef.Container
	RuntimeMetadata   = containerdef.RuntimeMetadata
	K8sMetadata       = containerdef.K8sMetadata
	EcsMetadata       = containerdef.EcsMetadata
	K8sSelector       = containerdef.K8sSelector
	RuntimeSelector   = containerdef.RuntimeSelector
	EcsSelector       = containerdef.EcsSelector
	ContainerSelector = containerdef.ContainerSelector
	ContainerResolver = containerdef.ContainerResolver

	EventType    = containerdef.EventType
	FuncNotify   = containerdef.FuncNotify
	PubSubEvent  = containerdef.PubSubEvent
	GadgetPubSub = containerdef.GadgetPubSub
)

const (
	EventTypeAddContainer       = containerdef.EventTypeAddContainer
	EventTypeRemoveContainer    = containerdef.EventTypeRemoveContainer
	EventTypePreCreateContainer = containerdef.EventTypePreCreateContainer
	EventTypeExecContainer      = containerdef.EventTypeExecContainer
)

// GetColumns returns the columns of Container.
func GetColumns() *columns.Columns[Container] { return containerdef.GetColumns() }

// NewGadgetPubSub returns an empty GadgetPubSub.
func NewGadgetPubSub() *GadgetPubSub { return containerdef.NewGadgetPubSub() }

// EventTypeFromString parses the String() form of an EventType.
func EventTypeFromString(s string) EventType { return containerdef.EventTypeFromString(s) }

// ContainerSelectorMatches tells whether c matches the selector s.
func ContainerSelectorMatches(s *ContainerSelector, c *Container) bool {
	return containerdef.ContainerSelectorMatches(s, c)
}

// NewSettledContainerForTest returns a Container whose SettledAtDiscovery()
// reports true, for tests in other packages. Not for production use.
func NewSettledContainerForTest() *Container { return containerdef.NewSettledContainerForTest() }

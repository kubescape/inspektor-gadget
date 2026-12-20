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

// The container types live in pkg/container-collection/containertypes, which
// does not import the Kubernetes client, the ECS SDK or the runtime clients.
// These aliases keep every existing importer of this package compiling.

import (
	"github.com/inspektor-gadget/inspektor-gadget/pkg/columns"
	containertypes "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection/containertypes"
)

type (
	Container         = containertypes.Container
	RuntimeMetadata   = containertypes.RuntimeMetadata
	K8sMetadata       = containertypes.K8sMetadata
	EcsMetadata       = containertypes.EcsMetadata
	K8sSelector       = containertypes.K8sSelector
	RuntimeSelector   = containertypes.RuntimeSelector
	EcsSelector       = containertypes.EcsSelector
	ContainerSelector = containertypes.ContainerSelector
	ContainerResolver = containertypes.ContainerResolver

	EventType    = containertypes.EventType
	FuncNotify   = containertypes.FuncNotify
	PubSubEvent  = containertypes.PubSubEvent
	GadgetPubSub = containertypes.GadgetPubSub
)

const (
	EventTypeAddContainer       = containertypes.EventTypeAddContainer
	EventTypeRemoveContainer    = containertypes.EventTypeRemoveContainer
	EventTypePreCreateContainer = containertypes.EventTypePreCreateContainer
	EventTypeExecContainer      = containertypes.EventTypeExecContainer
)

// GetColumns returns the columns of Container.
func GetColumns() *columns.Columns[Container] { return containertypes.GetColumns() }

// NewGadgetPubSub returns an empty GadgetPubSub.
func NewGadgetPubSub() *GadgetPubSub { return containertypes.NewGadgetPubSub() }

// EventTypeFromString parses the String() form of an EventType.
func EventTypeFromString(s string) EventType { return containertypes.EventTypeFromString(s) }

// ContainerSelectorMatches tells whether c matches the selector s.
func ContainerSelectorMatches(s *ContainerSelector, c *Container) bool {
	return containertypes.ContainerSelectorMatches(s, c)
}

// NewSettledContainerForTest returns a Container whose SettledAtDiscovery()
// reports true, for tests in other packages. Not for production use.
func NewSettledContainerForTest() *Container { return containertypes.NewSettledContainerForTest() }

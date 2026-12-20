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

// LookupContainerByNestedMntns always returns nil on non-Linux platforms:
// nested containers are tracked through Linux mount namespaces.
func (cc *ContainerCollection) LookupContainerByNestedMntns(mntnsid uint64) *Container {
	return nil
}

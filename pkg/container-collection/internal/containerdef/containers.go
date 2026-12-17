// Copyright 2022-2024 The Inspektor Gadget authors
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

package containerdef

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/moby/moby/client/pkg/stringid"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/columns"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

// Container represents a container with its metadata.
type Container struct {
	// Runtime contains the metadata of the container runtime
	Runtime RuntimeMetadata `json:"runtime,omitempty" column:"runtime" columnTags:"runtime"`

	// K8s contains the Kubernetes metadata of the container.
	K8s K8sMetadata `json:"k8s,omitempty" column:"k8s" columnTags:"kubernetes"`

	// Ecs contains the ECS metadata of the container.
	Ecs EcsMetadata `json:"ecs,omitempty" column:"ecs" columnTags:"ecs"`

	// Container's configuration is the config.json from the OCI runtime
	// spec
	OciConfig string `json:"ociConfig,omitempty"`

	// Bundle is the directory containing the config.json from the OCI
	// runtime spec
	// See https://github.com/opencontainers/runtime-spec/blob/main/bundle.md
	Bundle string `json:"bundle,omitempty"`

	// SandboxId is the sandbox id for the corresponding pod
	SandboxId string `json:"sandboxId,omitempty"`

	// Linux metadata can be derived from the pid via /proc/$pid/...
	Mntns       uint64 `json:"mntns,omitempty" column:"mntns,template:ns"`
	Netns       uint64 `json:"netns,omitempty" column:"netns,template:ns"`
	HostNetwork bool   `json:"hostNetwork,omitempty" column:"hostNetwork,width:11,fixed,hide"`
	CgroupPath  string `json:"cgroupPath,omitempty"`
	CgroupID    uint64 `json:"cgroupID,omitempty"`
	// Data required to find the container to Pod association in the
	// gadgettracermanager.
	CgroupV1 string `json:"cgroupV1,omitempty"`
	CgroupV2 string `json:"cgroupV2,omitempty"`

	// podLabelsAsString is the same as K8s.PodLabels but in a string representation.
	// Kept in sync via SetPodLabels() and GetPodLabelsAsString() helpers.
	// It is used to avoid re-serializing the map[string]string for every event.
	podLabelsAsString string

	// We keep an open file descriptor of the containers mount and net namespaces to be sure the
	// kernel doesn't reuse the inode id before we get rid of this container. This logic avoids
	// a race condition when the ns inode id is reused by a new container and we erroneously
	// pick events from it or enrich data using it.
	// These are only used when cachedContainers are enabled through WithTracerCollection().
	mntNsFd int
	netNsFd int

	// when the container was removed. Useful for running cached containers.
	deletionTimestamp time.Time

	// settledAtDiscovery is true when this container was discovered AFTER its
	// entrypoint had already execve'd, so ContainerPid() names the container's
	// own executable rather than the runtime shim. False (including the zero
	// value) means the container was discovered pre-exec, via the fanotify
	// hook intercepting `runc create` -- at that point the pid is still runc
	// itself, which is a Go binary with crypto/tls linked in, so treating it as
	// settled would let an offset-resolving uprobe gadget attach to runc host-
	// wide. That asymmetry makes this field safety-critical: it must only ever
	// be set true by the initialContainers drain in Initialize (the sole
	// discovery path that observes containers strictly post-exec), never by
	// the fanotify handler. Not serialized: it describes how we found the
	// container, not a property of the container itself.
	settledAtDiscovery bool
}

// SettledAtDiscovery reports whether this container's pid was already the
// settled entrypoint executable (not the runtime shim) at the moment it was
// discovered. See the settledAtDiscovery field doc for why this matters and
// which discovery paths may set it.
func (c *Container) SettledAtDiscovery() bool {
	return c.settledAtDiscovery
}

// NewSettledContainerForTest returns a Container whose SettledAtDiscovery()
// reports true. It exists so unit tests in OTHER packages (e.g.
// pkg/uprobetracer) can construct a settled Container directly, without
// standing up a real ContainerCollection just to exercise Initialize's
// initialContainers drain. Not for production use: settledAtDiscovery's
// safety-critical invariant (see its doc comment) depends on Initialize being
// the only PRODUCTION path that sets it true.
func NewSettledContainerForTest() *Container {
	return &Container{settledAtDiscovery: true}
}

// close releases any resources (like  file descriptors) the container is using.
func (c *Container) close() {
	// we run this in a goroutine to avoid blocking the caller as it can happen
	// if the container has an NFS mount
	go func() {
		if c.mntNsFd != 0 {
			unix.Close(c.mntNsFd)
			c.mntNsFd = 0
		}
		if c.netNsFd != 0 {
			unix.Close(c.netNsFd)
			c.netNsFd = 0
		}
	}()
}

type RuntimeMetadata struct {
	types.BasicRuntimeMetadata `json:",inline"`
}

type K8sMetadata struct {
	types.BasicK8sMetadata `json:",inline"`
	PodUID                 string `json:"podUID,omitempty"`

	ownerReference *metav1.OwnerReference
}

// EcsMetadata is an alias to types.EcsMetadata to avoid duplication.
// It contains both basic and extended ECS metadata (ARNs, availability zone, etc.)
type EcsMetadata = types.EcsMetadata

type K8sSelector struct {
	types.BasicK8sMetadata
}

type RuntimeSelector struct {
	// TODO: Support filtering by all the fields in BasicRuntimeMetadata
	ContainerName        string
	ContainerImageID     string
	ContainerImageDigest string
}

type EcsSelector struct {
	types.BasicEcsMetadata
}

type ContainerSelector struct {
	K8s     K8sSelector
	Runtime RuntimeSelector
	Ecs     EcsSelector
}

// GetOwnerReference returns the owner reference information of the
// container. Currently it's added to the seccomp profile as annotations
// to help users to identify the workflow of the profile. We "lazily
// enrich" this information because this operation is expensive and this
// information is only needed in some cases.
//
// The lookup itself talks to the Kubernetes API, so it lives in
// pkg/container-collection, which registers it when it is linked in. A binary
// that only imports the container types gets the cached owner reference or an
// error.
func (c *Container) GetOwnerReference(kubeconfigPath string) (*metav1.OwnerReference, error) {
	if c.K8s.ownerReference != nil {
		return c.K8s.ownerReference, nil
	}
	if ownerReferenceLookup == nil {
		return nil, errors.New("owner reference lookup unavailable: pkg/container-collection is not linked in")
	}
	if err := ownerReferenceLookup(c, kubeconfigPath); err != nil {
		return nil, err
	}
	return c.K8s.ownerReference, nil
}

func GetColumns() *columns.Columns[Container] {
	cols := columns.MustCreateColumns[Container]()

	cols.MustSetExtractor("runtime.containerImageName", func(container *Container) any {
		if container == nil {
			return ""
		}
		if strings.Contains(container.Runtime.ContainerImageName, "sha256") {
			return stringid.TruncateID(container.Runtime.ContainerImageName)
		}
		return container.Runtime.ContainerImageName
	})

	return cols
}

func (c *Container) K8sMetadata() *types.BasicK8sMetadata {
	return &c.K8s.BasicK8sMetadata
}

func (c *Container) RuntimeMetadata() *types.BasicRuntimeMetadata {
	return &c.Runtime.BasicRuntimeMetadata
}

func (c *Container) EcsMetadata() *types.BasicEcsMetadata {
	return &c.Ecs.BasicEcsMetadata
}

func (c *Container) UsesHostNetwork() bool {
	return c.HostNetwork
}

func (c *Container) ContainerPid() uint32 {
	return c.Runtime.ContainerPID
}

func (c *Container) K8sOwnerReference() *types.K8sOwnerReference {
	if c.K8s.ownerReference == nil {
		return &types.K8sOwnerReference{}
	}
	return &types.K8sOwnerReference{
		Kind: c.K8s.ownerReference.Kind,
		Name: c.K8s.ownerReference.Name,
	}
}

func (c *Container) K8sPodLabelsAsString() string {
	return c.podLabelsAsString
}

func (c *Container) SetPodLabels(podLabels map[string]string) {
	if len(podLabels) == 0 {
		// IsEnriched relies on c.K8s.PodLabels == nil to know if it
		// has been initialized.
		c.K8s.PodLabels = nil
		c.podLabelsAsString = ""
		return
	}

	kvPairs := make([]string, 0, len(podLabels))
	c.K8s.PodLabels = make(map[string]string, len(podLabels))
	for k, v := range podLabels {
		c.K8s.PodLabels[k] = v
		kvPairs = append(kvPairs, fmt.Sprintf("%s=%s", k, v))
	}
	c.podLabelsAsString = strings.Join(kvPairs, ",")
}

// IsPauseContainer checks whether a container is a Kubernetes pause container.
// Pause containers belong to a Kubernetes pod (PodName != "") but do not have
// a container name. Containers in non-Kubernetes environments (e.g. ECS, standalone Docker)
// or containers where runtime enrichment has not yet populated ContainerName must not be skipped.
func (c *Container) IsPauseContainer() bool {
	if c == nil {
		return false
	}
	return c.K8s.PodName != "" && c.K8s.ContainerName == ""
}

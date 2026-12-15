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
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/k8sutil"
)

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

// GetOwnerReference returns the owner reference information of the
// container. Currently it's added to the seccomp profile as annotations
// to help users to identify the workflow of the profile. We "lazily
// enrich" this information because this operation is expensive and this
// information is only needed in some cases.
func (c *Container) GetOwnerReference(kubeconfigPath string) (*metav1.OwnerReference, error) {
	if c.K8s.ownerReference != nil {
		return c.K8s.ownerReference, nil
	}

	kubeconfig, err := k8sutil.NewKubeConfig(kubeconfigPath, "container-collection/GetOwnerReference")
	if err != nil {
		return nil, fmt.Errorf("getting Kubernetes config: %w", err)
	}
	dynamicClient, err := dynamic.NewForConfig(kubeconfig)
	if err != nil {
		return nil, fmt.Errorf("getting get dynamic Kubernetes client: %w", err)
	}

	err = ownerReferenceEnrichment(dynamicClient, c, nil)
	if err != nil {
		return nil, fmt.Errorf("enriching owner reference: %w", err)
	}

	return c.K8s.ownerReference, nil
}

// maxOwnerReferenceDepth caps how many owner-reference hops the enricher will
// follow before giving up. Legitimate Kubernetes controller chains are shallow
// (Pod -> ReplicaSet -> Deployment, Pod -> Job -> CronJob: depth 3); this cap
// is a defensive backstop paired with the visited-set cycle check below.
const maxOwnerReferenceDepth = 8

func ownerReferenceEnrichment(
	dynamicClient dynamic.Interface,
	container *Container,
	ownerReferences []metav1.OwnerReference,
) error {
	resGroupVersion := "v1"
	resKind := "pods"
	resName := container.K8s.PodName
	resNamespace := container.K8s.Namespace

	var highestOwnerRef *metav1.OwnerReference

	// Kubernetes tolerates cycles in metadata.ownerReferences (the garbage
	// collector declines to delete them rather than rejecting them at
	// admission), so an unprivileged namespaced user can craft a cyclic
	// ownership graph. Without a visited set this loop walks the graph as
	// if it were a tree and never terminates, hammering the apiserver and
	// wedging the caller (the container-hook FAN_ACCESS_PERM permission
	// response is deferred until AddContainer returns).
	type visitedKey struct {
		namespace, kind, name string
	}
	visited := map[visitedKey]struct{}{
		{resNamespace, resKind, resName}: {},
	}

	// Iterate until we reach the highest level of reference with one of the
	// expected resource kind. Take into account that if this logic is changed,
	// the gadget cluster role needs to be updated accordingly.
	for depth := 0; depth < maxOwnerReferenceDepth; depth++ {
		if len(ownerReferences) == 0 {
			var err error
			ownerReferences, err = getOwnerReferences(dynamicClient,
				resNamespace, resKind, resGroupVersion, resName)
			if err != nil {
				return fmt.Errorf("getting %s/%s/%s/%s owner reference: %w",
					resNamespace, resKind, resGroupVersion, resName, err)
			}

			// No owner reference found
			if len(ownerReferences) == 0 {
				break
			}
		}

		ownerRef := getExpectedOwnerReference(ownerReferences)
		if ownerRef == nil {
			// None expected owner reference found
			break
		}

		// Update parameters for next iteration (Namespace does not change)
		highestOwnerRef = ownerRef
		resGroupVersion = ownerRef.APIVersion
		resKind = strings.ToLower(ownerRef.Kind) + "s"
		resName = ownerRef.Name
		ownerReferences = nil

		next := visitedKey{resNamespace, resKind, resName}
		if _, seen := visited[next]; seen {
			// Cycle in ownerReferences; stop walking and keep the last
			// valid owner we saw. Returning an error would just make the
			// caller log and continue, dropping the partial enrichment.
			break
		}
		visited[next] = struct{}{}
	}

	// Update container's owner reference (If any)
	if highestOwnerRef != nil {
		container.K8s.ownerReference = &metav1.OwnerReference{
			APIVersion: highestOwnerRef.APIVersion,
			Kind:       highestOwnerRef.Kind,
			Name:       highestOwnerRef.Name,
			UID:        highestOwnerRef.UID,
		}
	}

	return nil
}

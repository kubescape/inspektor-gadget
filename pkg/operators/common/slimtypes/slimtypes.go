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

// Package slimtypes holds the reduced Kubernetes objects the k8s inventory
// cache of pkg/operators/common serves (SlimPod, SlimService, SlimNode). It
// imports only the apimachinery object metadata, so code that reads these
// objects does not link in the Kubernetes client or the cache. The
// constructors from the full objects (NewSlimPod, NewSlimService) stay in
// pkg/operators/common.
package slimtypes

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type SlimObjectMeta struct {
	Name            string                  `json:"name"`
	Namespace       string                  `json:"namespace"`
	ResourceVersion string                  `json:"resourceVersion"`
	Labels          map[string]string       `json:"labels"`
	OwnerReferences []metav1.OwnerReference `json:"ownerReferences"`
}

// SlimPod is a reduced version of v1.Pod, it only contains the fields that are
// needed to enrich events.
type SlimPod struct {
	metav1.TypeMeta `json:",inline"`
	SlimObjectMeta  `json:",inline"`
	Spec            SlimPodSpec   `json:"spec"`
	Status          SlimPodStatus `json:"status"`
}

type SlimPodSpec struct {
	HostNetwork bool   `json:"hostNetwork"`
	NodeName    string `json:"nodeName"`
}

type SlimPodStatus struct {
	HostIP string `json:"hostIP"`
	PodIP  string `json:"podIP"`
}

// SlimService is a reduced version of v1.Service, it only contains the fields
// that are needed to enrich events.
type SlimService struct {
	metav1.TypeMeta `json:",inline"`
	SlimObjectMeta  `json:",inline"`
	Spec            SlimServiceSpec `json:"spec"`
}

type SlimServiceSpec struct {
	ClusterIP string            `json:"clusterIP"`
	Selector  map[string]string `json:"selector,omitempty"`
}

// SlimNode contains the node metadata needed to enrich network endpoints.
type SlimNode struct {
	Name string
}

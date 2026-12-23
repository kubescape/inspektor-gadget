// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullpolicy

// Container selects a container by runtime and full container ID.
type Container struct {
	Runtime string `yaml:"runtime" json:"runtime"`
	ID      string `yaml:"id" json:"id"`
}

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

// Package host provides ways to access the host filesystem.
//
// This file is the non-Linux stub: nothing here reads /proc or namespaces, so
// callers get empty values or ErrNotSupported.
package host

import (
	"errors"

	"github.com/spf13/cobra"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

// ErrNotSupported is returned by the functions that need Linux features.
var ErrNotSupported = errors.New("host: not supported on this platform")

var (
	HostRoot   string
	HostProcFs string
)

type Config struct {
	// AutoMountFilesystems is ignored on non-Linux platforms.
	AutoMountFilesystems bool
}

type ProcStat struct {
	StartedAt types.Time
}

func Init(config Config) error              { return nil }
func AddFlags(command *cobra.Command)       {}
func GetProcComm(pid int) string            { return "" }
func GetProcCmdline(pid int) []string       { return nil }
func GetProcStat(pid int) (ProcStat, error) { return ProcStat{}, ErrNotSupported }
func IsInitPidNs() (bool, error)            { return false, ErrNotSupported }
func IsHostPidNs() (bool, error)            { return false, ErrNotSupported }
func IsHostNetNs() (bool, error)            { return false, ErrNotSupported }
func IsHostCgroupNs() (bool, error)         { return false, ErrNotSupported }

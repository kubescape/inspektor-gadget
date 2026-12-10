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

package nestedcontainers

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

type procInfo struct {
	ppid  int
	mntns uint64
}

// readProcs returns the parent and the mount namespace of each process found
// in procRoot. Processes that end while it runs are skipped.
func readProcs(procRoot string) map[int]procInfo {
	procs := make(map[int]procInfo)

	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return procs
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}

		var st syscall.Stat_t
		if err := syscall.Stat(filepath.Join(procRoot, entry.Name(), "ns", "mnt"), &st); err != nil {
			continue
		}

		// The command name is in parentheses and can hold anything: the
		// fields are counted after the last ')'. The parent is the second
		// one.
		stat, err := os.ReadFile(filepath.Join(procRoot, entry.Name(), "stat"))
		if err != nil {
			continue
		}
		end := strings.LastIndexByte(string(stat), ')')
		if end < 0 {
			continue
		}
		fields := strings.Fields(string(stat[end+1:]))
		if len(fields) < 2 {
			continue
		}
		ppid, err := strconv.Atoi(fields[1])
		if err != nil {
			continue
		}

		procs[pid] = procInfo{ppid: ppid, mntns: st.Ino}
	}
	return procs
}

// edgesFromProcs guesses, for mount namespaces that already exist, which
// mount namespace each was created from: the one of the parent of a process
// that runs in it. This is how a container runtime inside a container starts
// a nested container.
//
// A namespace with a process whose parent is in the host namespace is an
// ordinary container (its first process, or one that entered it), and gets no
// edge.
func edgesFromProcs(procs map[int]procInfo, hostMntns uint64) map[uint64]uint64 {
	pids := make([]int, 0, len(procs))
	for pid := range procs {
		pids = append(pids, pid)
	}
	sort.Ints(pids)

	edges := make(map[uint64]uint64)
	fromHost := make(map[uint64]bool)
	for _, pid := range pids {
		proc := procs[pid]
		parent, ok := procs[proc.ppid]
		if !ok || proc.mntns == hostMntns || parent.mntns == proc.mntns {
			continue
		}
		if parent.mntns == hostMntns {
			fromHost[proc.mntns] = true
			continue
		}
		// The process with the lowest pid wins.
		if _, ok := edges[proc.mntns]; !ok {
			edges[proc.mntns] = parent.mntns
		}
	}
	for mntns := range fromHost {
		delete(edges, mntns)
	}
	return edges
}

// ancestorsFromEdges turns the guessed edges (namespace -> the one it was
// created from) into the ancestors of each namespace, the nearest first. Like
// the eBPF program, it keeps the oldest MaxDepth of them. order lists every
// namespace of the edges, each after its ancestors.
func ancestorsFromEdges(edges map[uint64]uint64) (order []uint64, ancestors map[uint64][]uint64) {
	ancestors = make(map[uint64][]uint64)
	depth := make(map[uint64]int)
	all := make(map[uint64]bool)
	for mntns, parent := range edges {
		all[mntns] = true
		all[parent] = true
	}

	for mntns := range all {
		var chain []uint64
		seen := map[uint64]bool{mntns: true}
		for cur := mntns; ; {
			parent, ok := edges[cur]
			if !ok || seen[parent] {
				break
			}
			seen[parent] = true
			chain = append(chain, parent)
			cur = parent
		}
		depth[mntns] = len(chain)
		if len(chain) > MaxDepth {
			chain = chain[len(chain)-MaxDepth:]
		}
		ancestors[mntns] = chain
		order = append(order, mntns)
	}

	sort.Slice(order, func(i, j int) bool {
		if depth[order[i]] != depth[order[j]] {
			return depth[order[i]] < depth[order[j]]
		}
		return order[i] < order[j]
	})
	return order, ancestors
}

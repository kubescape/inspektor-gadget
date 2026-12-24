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
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/cilium/ebpf"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/host"
)

// The kernel has no stable event for the end of a mount namespace: no
// tracepoint, and no system call, since a namespace ends when its last
// reference goes (a process that exits, a file descriptor that is closed, a
// bind mount that is removed). So the entries of the namespaces that are gone
// are removed from here, from time to time.
//
// This is only housekeeping. An entry that is still there when its id is
// given to a new namespace is replaced or deleted by the eBPF programs, and
// the generations keep a namespace from being attributed to the next owner of
// the id of an ancestor.

// goneEntry is an entry that was seen without a process in its namespace.
type goneEntry struct {
	gen   uint64
	since time.Time
}

// liveMntns returns the mount namespaces that have a task (see
// liveNamespaces).
func liveMntns(procRoot string) map[uint64]bool {
	live, _ := liveNamespaces(procRoot)
	return live
}

// liveNamespaces returns the mount namespaces that have a task, and for each
// of them the network namespaces its tasks are in. A thread can be in other
// namespaces than its process, so every thread is looked at. It returns nil
// when procRoot cannot be read.
func liveNamespaces(procRoot string) (map[uint64]bool, map[uint64]map[uint32]bool) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, nil
	}
	live := make(map[uint64]bool)
	netns := make(map[uint64]map[uint32]bool)
	var st, netSt syscall.Stat_t
	for _, entry := range entries {
		if _, err := strconv.Atoi(entry.Name()); err != nil {
			continue
		}
		taskDir := filepath.Join(procRoot, entry.Name(), "task")
		tasks, err := os.ReadDir(taskDir)
		if err != nil {
			continue
		}
		for _, task := range tasks {
			if err := syscall.Stat(filepath.Join(taskDir, task.Name(), "ns", "mnt"), &st); err != nil {
				continue
			}
			live[st.Ino] = true
			if err := syscall.Stat(filepath.Join(taskDir, task.Name(), "ns", "net"), &netSt); err != nil {
				continue
			}
			if netns[st.Ino] == nil {
				netns[st.Ino] = make(map[uint32]bool)
			}
			netns[st.Ino][uint32(netSt.Ino)] = true
		}
	}
	return live, netns
}

// syncNetns brings the map of the network namespaces that hold a nested
// container in line with the entries of the tracker: the network namespaces
// of the tasks whose mount namespace has an entry. netnsByMntns is the second
// result of liveNamespaces.
//
// The eBPF programs add a network namespace when a nested mount namespace is
// created in it. This adds the ones that existed before the tracker started,
// and deletes the ones that hold no such task any more, the second time in a
// row they are found so: a namespace that was added since netnsByMntns was
// read is found in use by the next run.
//
// The mount namespace of a container that had a nested container keeps its
// entry while it has a task, so its network namespace stays in the map as
// long as the container runs.
func (t *tracker) syncNetns(netnsByMntns map[uint64]map[uint32]bool) {
	// Without the namespaces in use, everything would look gone.
	if t.netns == nil || len(netnsByMntns) == 0 {
		return
	}

	wanted := make(map[uint32]bool)
	var mntns uint64
	var e Entry
	iter := t.nested.Iterate()
	for iter.Next(&mntns, &e) {
		for netns := range netnsByMntns[mntns] {
			// A packet without socket record is never kept in the
			// network namespace of the host.
			if netns != 0 && netns != t.hostNetns {
				wanted[netns] = true
			}
		}
	}

	for netns := range wanted {
		t.netns.Update(netns, uint32(1), ebpf.UpdateNoExist)
		delete(t.netnsGone, netns)
	}

	var stale []uint32
	var netns, val uint32
	present := make(map[uint32]bool)
	netIter := t.netns.Iterate()
	for netIter.Next(&netns, &val) {
		present[netns] = true
		if wanted[netns] {
			continue
		}
		if t.netnsGone[netns] {
			stale = append(stale, netns)
		} else {
			t.netnsGone[netns] = true
		}
	}
	for _, netns := range stale {
		t.netns.Delete(netns)
		delete(t.netnsGone, netns)
	}
	for netns := range t.netnsGone {
		if !present[netns] {
			delete(t.netnsGone, netns)
		}
	}
}

// cleanup deletes the entries of the namespaces that are not in live and were
// not in it for at least grace. An entry is kept that long for the events of
// a short-lived nested container (an image build step), which are read after
// it ended and still need their container.
func (t *tracker) cleanup(now time.Time, live map[uint64]bool, grace time.Duration) {
	// Without a list of the namespaces in use, everything would look gone.
	if len(live) == 0 {
		return
	}

	entries := make(map[uint64]Entry)
	var mntns uint64
	var e Entry
	iter := t.nested.Iterate()
	for iter.Next(&mntns, &e) {
		entries[mntns] = e
	}

	for mntns, e := range entries {
		if live[mntns] {
			delete(t.gone, mntns)
			continue
		}
		// An entry that is new since live was read is taken for gone
		// here. It is found alive by the next run.
		seen, ok := t.gone[mntns]
		if !ok || seen.gen != e.Gen {
			t.gone[mntns] = goneEntry{gen: e.Gen, since: now}
			continue
		}
		if now.Sub(seen.since) < grace {
			continue
		}
		t.deleteGeneration(mntns, e.Gen)
		delete(t.gone, mntns)
	}
	for mntns := range t.gone {
		if _, ok := entries[mntns]; !ok {
			delete(t.gone, mntns)
		}
	}
}

// deleteGeneration deletes the entry of mntns if it still has the generation
// gen. The id can have been given to a new namespace in the meantime, whose
// entry must stay.
func (t *tracker) deleteGeneration(mntns, gen uint64) {
	var e Entry
	err := t.nested.LookupAndDelete(mntns, &e)
	switch {
	case err == nil:
		if e.Gen != gen {
			// Taken out in one step with the lookup, so nothing
			// was lost: put it back.
			t.nested.Update(mntns, e, ebpf.UpdateNoExist)
		}
	case errors.Is(err, ebpf.ErrKeyNotExist):
	default:
		// A kernel before 5.14 cannot look up and delete in one step.
		if cur, ok := t.lookup(mntns); ok && cur.Gen == gen {
			t.nested.Delete(mntns)
		}
	}
}

func (t *tracker) cleanupLoop(interval, grace time.Duration) {
	defer t.wg.Done()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-t.done:
			return
		case now := <-ticker.C:
			live, netnsByMntns := liveNamespaces(host.HostProcFs)
			t.cleanup(now, live, grace)
			t.syncNetns(netnsByMntns)
		}
	}
}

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

package datasource

import (
	"sync"
	"time"
)

// LostDataChecker is registered by a reader that finds lost samples by
// polling, such as the eBPF operator's ring buffer tracer with a lost sample
// map. After each poll the reader reports, with SetCheckedAt, a time up to
// which every loss it can see has been added to LostDataTotal.
type LostDataChecker struct {
	// checkedAt is guarded by lostDataCheckers.mu. The zero time means the
	// reader has not completed a poll yet.
	checkedAt time.Time
}

var lostDataCheckers = struct {
	mu  sync.Mutex
	set map[*LostDataChecker]struct{}
}{set: map[*LostDataChecker]struct{}{}}

// RegisterLostDataChecker adds a checker to the set read by
// LostDataCheckedAt. Until its first SetCheckedAt, the checker holds
// LostDataCheckedAt at the zero time. Call Unregister when the reader stops.
func RegisterLostDataChecker() *LostDataChecker {
	c := &LostDataChecker{}
	lostDataCheckers.mu.Lock()
	lostDataCheckers.set[c] = struct{}{}
	lostDataCheckers.mu.Unlock()
	return c
}

// SetCheckedAt records that every loss this checker's reader can see that
// happened before t has been added to LostDataTotal. The reader adds the
// losses first and calls SetCheckedAt after.
func (c *LostDataChecker) SetCheckedAt(t time.Time) {
	lostDataCheckers.mu.Lock()
	c.checkedAt = t
	lostDataCheckers.mu.Unlock()
}

// Unregister removes the checker from the set read by LostDataCheckedAt.
func (c *LostDataChecker) Unregister() {
	lostDataCheckers.mu.Lock()
	delete(lostDataCheckers.set, c)
	lostDataCheckers.mu.Unlock()
}

// LostDataCheckedAt returns the time up to which LostDataTotal includes the
// losses found by polling: the earliest SetCheckedAt time over the registered
// checkers, or the zero time if one of them has not completed a poll yet. With
// no checker registered it returns time.Now().
//
// The eBPF operator registers one checker per running ring buffer tracer that
// has a lost sample map, and polls that map about once a second, so the
// returned time trails real time by about a second. Perf buffer losses are not
// covered: they come with the records and are counted when the reader reaches
// them. Ring buffers without a lost sample map report no losses at all.
//
// Read LostDataCheckedAt before LostDataTotal: a total read after a checked
// time T includes every loss the checkers found before T.
func LostDataCheckedAt() time.Time {
	lostDataCheckers.mu.Lock()
	defer lostDataCheckers.mu.Unlock()
	if len(lostDataCheckers.set) == 0 {
		return time.Now()
	}
	var earliest time.Time
	first := true
	for c := range lostDataCheckers.set {
		if first || c.checkedAt.Before(earliest) {
			earliest = c.checkedAt
			first = false
		}
	}
	return earliest
}

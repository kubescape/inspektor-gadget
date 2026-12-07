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

// LostDataChecker is registered by a reader whose losses are counted in
// LostDataTotal, such as the eBPF operator's ring buffer tracer with a lost
// sample map. After each poll the reader reports, with SetCheckedAt, a time up
// to which every loss it can see has been added to LostDataTotal.
//
// A reader that cannot tell up to when its losses are counted registers a
// checker and never calls SetCheckedAt, so LostDataCheckedAt stays at the zero
// time: the eBPF operator does this for each perf buffer tracer. A reader that
// stops without a last successful poll does not unregister its checker, so
// LostDataCheckedAt never moves past its last successful poll for the life of
// the process.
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
// The eBPF operator registers one checker per ring buffer tracer that has a
// lost sample map, and polls that map about once a second, so the returned time
// trails real time by about a second. When such a tracer stops, its eBPF
// programs can still be attached for a while, so its checker stays frozen at
// its last poll until the gadget instance is closed: once every program is
// detached, the operator polls a last time and unregisters the checker. If
// that poll fails, or the instance is never closed, the checker stays, frozen
// at its last successful poll (or the zero time), for the life of the process.
//
// Perf buffer losses come with the records and are counted only when the
// reader reaches them, so the operator registers a checker for each perf
// buffer tracer that never advances and is never unregistered: while a perf
// buffer tracer runs, and after one ran, LostDataCheckedAt returns the zero
// time. Ring buffers without a lost sample map report no losses at all and
// register no checker.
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

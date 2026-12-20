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

//go:build !linux && !withoutebpf

package gadgets

import (
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
)

// WallTimeFromBootTime is the non-Linux counterpart of the Linux helper.
// There is no CLOCK_BOOTTIME based BPF timestamp on these platforms, so a zero
// timestamp returns the current time and any other value is read as nanoseconds
// since the Unix epoch.
func WallTimeFromBootTime(ts uint64) types.Time {
	if ts == 0 {
		return types.Time(time.Now().UnixNano())
	}
	return types.Time(time.Unix(0, int64(ts)).UnixNano())
}

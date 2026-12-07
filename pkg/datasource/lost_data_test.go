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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestReportLostDataAddsToLostDataTotal is not parallel: LostDataTotal is
// process-wide, so it checks the increase caused by its own reports only.
func TestReportLostDataAddsToLostDataTotal(t *testing.T) {
	ds1, err := New(TypeSingle, "lost1")
	require.NoError(t, err)
	ds2, err := New(TypeArray, "lost2")
	require.NoError(t, err)

	before := LostDataTotal()

	ds1.ReportLostData(5)
	require.Equal(t, before+5, LostDataTotal(), "the count must include the lost samples at once")

	ds2.ReportLostData(3)
	ds1.ReportLostData(0)
	require.Equal(t, before+8, LostDataTotal(), "reports from every data source add up, by sample count")
}

// TestLostDataCheckedAt is not parallel: the set of checkers is process-wide.
func TestLostDataCheckedAt(t *testing.T) {
	before := time.Now()
	require.False(t, LostDataCheckedAt().Before(before), "with no checker registered it returns the current time")

	c1 := RegisterLostDataChecker()
	t.Cleanup(c1.Unregister) // a failed require must not leak it into later tests
	require.True(t, LostDataCheckedAt().IsZero(), "a checker without a completed poll holds it at the zero time")

	t1 := time.Now().Add(-3 * time.Second)
	c1.SetCheckedAt(t1)
	require.Equal(t, t1, LostDataCheckedAt())

	c2 := RegisterLostDataChecker()
	t.Cleanup(c2.Unregister) // a failed require must not leak it into later tests
	t2 := time.Now().Add(-time.Second)
	c2.SetCheckedAt(t2)
	require.Equal(t, t1, LostDataCheckedAt(), "it is the earliest checked time over the checkers")

	t3 := time.Now()
	c1.SetCheckedAt(t3)
	require.Equal(t, t2, LostDataCheckedAt(), "it follows the checker that is now the earliest")

	c2.Unregister()
	require.Equal(t, t3, LostDataCheckedAt(), "an unregistered checker no longer counts")

	c1.Unregister()
	after := time.Now()
	require.False(t, LostDataCheckedAt().Before(after), "with every checker unregistered it returns the current time again")
}

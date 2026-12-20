// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestImageOriginSnapshotValidation(t *testing.T) {
	valid := ImageOriginKey{Inode: 42, Major: 8, Minor: 1}
	for _, snapshot := range []*ImageOriginSnapshot{
		{Complete: false},
		{Complete: true, Keys: []ImageOriginKey{{}}},
		{Complete: true, Keys: []ImageOriginKey{{Inode: 1, Major: 1 << 12}}},
		{Complete: true, Keys: []ImageOriginKey{{Inode: 1, Minor: 1 << 20}}},
		{Complete: true, Keys: []ImageOriginKey{valid, valid}},
		{Complete: true, Keys: make([]ImageOriginKey, MaxImageOrigins+1)},
	} {
		require.Error(t, ValidateImageOriginSnapshot(snapshot))
	}
	require.NoError(t, ValidateImageOriginSnapshot(nil))
	require.NoError(t, ValidateImageOriginSnapshot(&ImageOriginSnapshot{Complete: true}))
	require.NoError(t, ValidateImageOriginSnapshot(&ImageOriginSnapshot{Complete: true, Keys: []ImageOriginKey{valid}}))
	require.NoError(t, ValidateImageOriginSnapshot(&ImageOriginSnapshot{Complete: true, Keys: make([]ImageOriginKey, 0, MaxImageOrigins)}))
}

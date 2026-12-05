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

package kubemanager

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/nestedcontainers"
)

func TestNestedContainersParam(t *testing.T) {
	k := &KubeManager{}
	p := k.GlobalParamDescs().ToParams().Get(ParamNestedContainers)
	require.NotNil(t, p)
	require.False(t, p.AsBool(), "must be off by default")
}

// TestCloseNotStarted: a manager that did not start the tracker does
// not stop it.
func TestCloseNotStarted(t *testing.T) {
	k := &KubeManager{}
	require.NoError(t, k.Close())
	require.False(t, k.nestedStarted)
	require.Nil(t, nestedcontainers.Map())
}

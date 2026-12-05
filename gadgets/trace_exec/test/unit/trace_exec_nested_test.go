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

package tests

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	gadgettesting "github.com/inspektor-gadget/inspektor-gadget/gadgets/testing"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/nestedcontainers"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/gadgetrunner"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/testing/utils"
)

// TestTraceExecNested checks the mount namespace filter with nested
// containers: a process in a mount namespace that was created from a selected
// one is traced. The runner plays the selected container, and a child that it
// starts in a new mount namespace plays the nested container.
func TestTraceExecNested(t *testing.T) {
	gadgettesting.InitUnitTest(t)

	require.NoError(t, nestedcontainers.Start())
	t.Cleanup(nestedcontainers.Stop)

	testCases := map[string]struct {
		// nested: the gadget gets the map of the tracker.
		nested bool
		// selectRunner: the mount namespace of the runner is selected.
		// Otherwise an unrelated one is.
		selectRunner bool
		// actions of the child before it runs the marker.
		actions   []string
		wantEvent bool
	}{
		"off": {selectRunner: true},
		"on":  {nested: true, selectRunner: true, wantEvent: true},
		// The child moves to one more mount namespace before the marker.
		"chain": {nested: true, selectRunner: true, actions: []string{utils.NestedChildUnshare}, wantEvent: true},
		// Another gadget selects the runner, this one does not.
		"other_tracer": {nested: true},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			marker := "nested-marker-" + name
			runner := utils.NewRunnerWithTest(t, nil)

			selected := runner.Info.MountNsID
			if !testCase.selectRunner {
				selected += 100
			}

			var child *utils.NestedChild
			opts := gadgetrunner.GadgetRunnerOpts[ExpectedTraceExecEvent]{
				Image:   "trace_exec",
				Timeout: 5 * time.Second,
				ParamValues: api.ParamValues{
					"operator.oci.ebpf.ignore-failed": "false",
				},
				MntnsFilterMap: utils.CreateMntNsFilterMap(t, selected),
				OnGadgetRun: func(gadgetCtx operators.GadgetContext) error {
					actions := append(append([]string{}, testCase.actions...),
						utils.NestedChildExec("/bin/echo", marker))
					child = utils.StartNestedChild(t, runner, actions...)
					return nil
				},
			}
			if testCase.nested {
				opts.NestedMntnsMap = nestedcontainers.Map()
			}
			gadgetRunner := gadgetrunner.NewGadgetRunner(t, opts)
			gadgetRunner.RunGadget()

			var got []ExpectedTraceExecEvent
			for _, ev := range gadgetRunner.CapturedEvents {
				if strings.Contains(ev.Args, marker) {
					got = append(got, ev)
				}
			}
			if !testCase.wantEvent {
				require.Empty(t, got, "the nested process must not be traced")
				return
			}
			require.Len(t, got, 1, "the nested process must be traced once")
			require.Equal(t, child.MntnsID, got[0].Proc.MntNsID,
				"the event keeps the mount namespace of the nested process")
			require.NotEqual(t, runner.Info.MountNsID, got[0].Proc.MntNsID)
		})
	}
}

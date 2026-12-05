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

	"github.com/cilium/ebpf"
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

// TestTraceExecNestedGeneration checks that the filter does not trust the id
// of an ancestor alone. Mount namespace ids are reused: an entry that names
// the id of the selected mount namespace, from the time that id belonged to
// another namespace, must not get its events through. The map is written by
// hand, as the tracker would.
func TestTraceExecNestedGeneration(t *testing.T) {
	gadgettesting.InitUnitTest(t)

	const selectedGen = 7

	testCases := map[string]struct {
		// ancestorGen is the generation of the selected namespace that the
		// entry of the child remembers.
		ancestorGen uint64
		// position of the selected namespace in the ancestors of the child.
		position int
		// freed: the entry of the child, or of the selected namespace, is
		// left from a namespace that was freed.
		childFreed    bool
		selectedFreed bool
		wantEvent     bool
	}{
		"same_generation":             {ancestorGen: selectedGen, wantEvent: true},
		"same_generation_far":         {ancestorGen: selectedGen, position: nestedcontainers.MaxDepth - 1, wantEvent: true},
		"earlier_owner_of_the_id":     {ancestorGen: selectedGen - 1},
		"stale_entry_of_the_child":    {ancestorGen: selectedGen, childFreed: true},
		"stale_entry_of_the_selected": {ancestorGen: selectedGen, selectedFreed: true},
	}

	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			marker := "nested-generation-" + name
			runner := utils.NewRunnerWithTest(t, nil)
			selected := runner.Info.MountNsID

			spec := nestedcontainers.MapSpec
			nestedMap, err := ebpf.NewMap(&spec)
			require.NoError(t, err)
			t.Cleanup(func() { nestedMap.Close() })

			opts := gadgetrunner.GadgetRunnerOpts[ExpectedTraceExecEvent]{
				Image:   "trace_exec",
				Timeout: 5 * time.Second,
				ParamValues: api.ParamValues{
					"operator.oci.ebpf.ignore-failed": "false",
				},
				MntnsFilterMap: utils.CreateMntNsFilterMap(t, selected),
				NestedMntnsMap: nestedMap,
				OnGadgetRun: func(gadgetCtx operators.GadgetContext) error {
					child := utils.StartNestedChild(t, runner)

					entry := nestedcontainers.Entry{Gen: 20}
					for i := 0; i < testCase.position; i++ {
						// Namespaces in between, which nobody selects.
						entry.Ancestors[i] = selected + 1000 + uint64(i)
						entry.AncestorGens[i] = 1
					}
					entry.Ancestors[testCase.position] = selected
					entry.AncestorGens[testCase.position] = testCase.ancestorGen
					if testCase.childFreed {
						entry.Freed = 1
					}
					selectedEntry := nestedcontainers.Entry{Gen: selectedGen}
					if testCase.selectedFreed {
						selectedEntry.Freed = 1
					}
					require.NoError(t, nestedMap.Put(child.MntnsID, entry))
					require.NoError(t, nestedMap.Put(selected, selectedEntry))

					child.Do(t, utils.NestedChildExec("/bin/echo", marker))
					return nil
				},
			}
			gadgetRunner := gadgetrunner.NewGadgetRunner(t, opts)
			gadgetRunner.RunGadget()

			var got []ExpectedTraceExecEvent
			for _, ev := range gadgetRunner.CapturedEvents {
				if strings.Contains(ev.Args, marker) {
					got = append(got, ev)
				}
			}
			if testCase.wantEvent {
				require.Len(t, got, 1, "the nested process must be traced once")
			} else {
				require.Empty(t, got, "a namespace below an earlier owner of the id must not be traced")
			}
		})
	}
}

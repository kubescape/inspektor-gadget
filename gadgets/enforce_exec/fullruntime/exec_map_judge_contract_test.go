// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestExecMapJudgeContract drives the executable-mapping gate's verdict
// (full/shared_exec_map_judge.h: em_judge, em_verdict, em_refuse) on the
// host, at -O0 and -O2: one mapping gives one judged count, one reason
// cell and at most one event with the real reason, also when the route
// moves between the image lookup and the K3 re-check (the last pass
// decides, never UNKNOWN).
func TestExecMapJudgeContract(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Fatal(err)
	}
	for _, optimization := range []string{"-O0", "-O2"} {
		t.Run(optimization, func(t *testing.T) {
			binary := filepath.Join(t.TempDir(), "judge")
			args := []string{
				"-std=gnu11", optimization, "-Wall", "-Wextra", "-Werror",
				"-iquote", "../full", "testdata/exec_map_judge_contract.c", "-o", binary,
			}
			if out, err := exec.CommandContext(t.Context(), cc, args...).CombinedOutput(); err != nil {
				t.Fatalf("compile judge fixture: %v\n%s", err, out)
			}
			for _, scenario := range []string{"route-moves", "retried-cover", "two-publishes", "plain", "k3-unknown-fault"} {
				t.Run(scenario, func(t *testing.T) {
					out, err := exec.CommandContext(t.Context(), binary, scenario).CombinedOutput()
					if err != nil {
						t.Fatalf("judge contract: %v\n%s", err, out)
					}
					if !strings.Contains(string(out), scenario+": PASS") {
						t.Fatalf("scenario did not run: %q", out)
					}
				})
			}
		})
	}
	// The product gate is the header the contract drives.
	raw, err := os.ReadFile("../full/shared_exec_map.h")
	if err != nil {
		t.Fatal(err)
	}
	src := squashSpace(string(raw))
	for _, pin := range []string{`#include "shared_exec_map_cells.h"`, `#include "shared_exec_map_judge.h"`} {
		if strings.Count(src, squashSpace(pin)) != 1 {
			t.Errorf("gate pin missing or duplicated: %s", pin)
		}
	}
}

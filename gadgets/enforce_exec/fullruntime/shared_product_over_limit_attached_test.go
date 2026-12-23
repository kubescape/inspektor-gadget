// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !withoutebpf

package fullruntime

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// TestAuditOverLimitAttached: an Audit container forks more live children
// than its TASK share (IG_OVER_LIMIT_CHILDREN, default 140, with the profile's
// 128). The forks over the limit run unchecked, so the binding stays at its
// TASK own-limit (RefusedTaskActive) for as long as they live, also well past
// the 60 s refusal window, and clears once they have exited. Environment as
// for TestAnchorRootUserNSAttached.
func TestAuditOverLimitAttached(t *testing.T) {
	children := envInt(t, "IG_OVER_LIMIT_CHILDREN", 140)
	e := anchorRootStart(t)
	id, err := anchorRootDocker("run", "-d", "--tmpfs", "/w:exec,mode=755", e.image, "/h/k", "holds", "/w/go", "/w/stop", strconv.Itoa(children))
	if err != nil {
		t.Fatalf("docker run: %s: %v", id, err)
	}
	c := &anchorRootContainer{id: id}
	t.Cleanup(c.kill)
	if err := c.locate(); err != nil {
		t.Fatal(err)
	}
	waitLog := func(what string, within time.Duration) string {
		t.Helper()
		for deadline := time.Now().Add(within); ; time.Sleep(20 * time.Millisecond) {
			logs, _ := anchorRootDocker("logs", id)
			if strings.Contains(logs, what) {
				return logs
			}
			if time.Now().After(deadline) {
				t.Fatalf("container %s: no %q in %s: %s", id, what, within, logs)
			}
		}
	}
	waitLog("READY", 20*time.Second)
	s, err := e.bind(c)
	if err != nil {
		t.Fatal(err)
	}
	policy := SharedBindingPolicy{Source: sharedM4Policy("over-limit", "1", fullpolicy.Audit, fullpolicy.Allow), Container: "c"}
	if _, err := s.Publish(e.ctx, policy); err != nil {
		t.Fatalf("publish: %v", err)
	}
	touch := func(name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(fmt.Sprintf("/proc/%d/root", c.pid), "w", name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	touch("go")
	logs := waitLog("HOLDS ok=", 30*time.Second)
	if !strings.Contains(logs, fmt.Sprintf("HOLDS ok=%d fail=0", children)) {
		t.Fatalf("Audit forks refused: %s", logs)
	}
	forked := time.Now()
	limited := func() (bool, SharedBindingStatus) {
		st := s.Inspect()
		if !st.RefusalsKnown {
			t.Fatalf("refusal counts unknown: %+v", st)
		}
		return st.RefusedTaskActive, st
	}
	// The forks over the limit were refused a TASK: the binding is at its
	// limit within a leak tick or two.
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(time.Second) {
		if ok, _ := limited(); ok {
			break
		}
		if time.Now().After(deadline) {
			_, st := limited()
			t.Fatalf("not at the TASK limit after %d forks: %+v", children, st)
		}
	}
	// Well past the refusal window, with the children still alive.
	for time.Since(forked) < sharedRefusalWindow+15*time.Second {
		time.Sleep(time.Second)
		if ok, st := limited(); !ok {
			t.Fatalf("TASK limit cleared %s after the forks while %d children still run: %+v",
				time.Since(forked).Round(time.Second), children, st)
		}
	}
	_, st := limited()
	t.Logf("held %s after the forks: %+v", time.Since(forked).Round(time.Second), st)
	touch("stop")
	waitLog("HOLDS done", 30*time.Second)
	stopped := time.Now()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(time.Second) {
		if ok, _ := limited(); !ok {
			break
		}
		if time.Now().After(deadline) {
			_, st := limited()
			t.Fatalf("TASK limit still set 30 s after the children exited: %+v", st)
		}
	}
	t.Logf("cleared %s after the children exited", time.Since(stopped).Round(time.Second))
}

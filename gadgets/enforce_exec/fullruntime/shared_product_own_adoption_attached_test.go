// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && !withoutebpf

package fullruntime

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
)

// TestOwnAdoptionRefusalAttached: a Strict container whose adoption of a
// running container (as after an agent restart) is refused for its own
// condition keeps refusing its own forks, and each refusal counts in the
// ADOPTION cell, outside the node's fail-closed rate: the node never goes
// NotReady, and a Strict neighbour adopted on the same node runs its allowed
// execs throughout, none refused. Environment as for
// TestAnchorRootUserNSAttached (IG_ANCHOR_ROOT_IMAGE with the helper's forks
// and execs modes, and the product layout).
//
// Each refused init is the helper's forks mode: it idles (no fork) until the
// host creates its go file, so the adoption sees it as the case sets it up,
// then forks ownForks times; a refused fork never ends its loop.
//   - identity: a child lives through the adoption (AdoptionIdentity);
//   - userns: the init entered a user namespace of its own
//     (AdoptionUserNamespaceNotHost, code 1);
//   - chroot: the init runs chrooted into a tmpfs directory
//     (AdoptionRootNotNamespaceRoot, code 1);
//   - busy: the init forks from the start (AdoptionIdentity,
//     AdoptionCloneRefused or AdoptionThreadExited, as the fork lands; an
//     adoption with no fork in flight starts the case over). A fork that
//     lands between pass 1 and finish unrefused, or a listed task the
//     adoption refuses, is a node reason (AdoptionFinishRefused,
//     AdoptionTaskRefused): the test then checks that side instead (no
//     own marker, the refused forks in ADMISSION) and judges no Ready after
//     it, as that node rightly counts them.
func TestOwnAdoptionRefusalAttached(t *testing.T) {
	const ownForks = 2000
	e := anchorRootStart(t)
	rate := func(i int) uint64 {
		var v uint64
		if err := e.mapOf(sharedFailClosedRatesMap).Lookup(uint32(i), &v); err != nil {
			t.Fatalf("%s[%d]: %v", sharedFailClosedRatesMap, i, err)
		}
		return v
	}
	start := func(flags []string, args ...string) *anchorRootContainer {
		t.Helper()
		run := append([]string{"run", "-d", "--tmpfs", "/w:exec,mode=755"}, flags...)
		id, err := anchorRootDocker(append(append(run, e.image), args...)...)
		if err != nil {
			t.Fatalf("docker run: %s: %v", id, err)
		}
		c := &anchorRootContainer{id: id}
		t.Cleanup(c.kill)
		if err := c.locate(); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if logs, _ := anchorRootDocker("logs", id); strings.Contains(logs, "READY") {
				return c
			}
			if time.Now().After(deadline) {
				t.Fatalf("container %s not ready", id)
			}
		}
	}
	// touch creates name in the init's /w (a chrooted init's root is its
	// tmpfs directory, which holds its own w).
	touch := func(c *anchorRootContainer, name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(fmt.Sprintf("/proc/%d/root", c.pid), "w", name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// result waits for the helper's "<what> ok=N fail=M" line.
	result := func(c *anchorRootContainer, what string) (ok, fail int) {
		t.Helper()
		re := regexp.MustCompile(what + ` ok=(\d+) fail=(\d+)`)
		for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			logs, _ := anchorRootDocker("logs", c.id)
			if m := re.FindStringSubmatch(logs); m != nil {
				ok, _ = strconv.Atoi(m[1])
				fail, _ = strconv.Atoi(m[2])
				return ok, fail
			}
			if time.Now().After(deadline) {
				t.Fatalf("container %s: no %s line in %q", c.id, what, logs)
			}
		}
	}
	strict := func(name string) SharedBindingPolicy {
		return SharedBindingPolicy{Source: sharedM4Policy("own-adoption-"+name, "1", fullpolicy.Enforce, fullpolicy.Allow), Container: "c"}
	}
	// nodeReason: the busy case lost its race to a node reason, whose
	// refusals rightly count in the node rate; Ready is not judged after it.
	nodeReason := false
	ready := func(what string) {
		t.Helper()
		h, err := e.node.FailClosedHealth()
		// No node reason so far: no claim of a refused adoption, before or
		// after its verdict, is in the node rate.
		if h.Recent.Admission != 0 {
			t.Errorf("%s: node rate holds %d ADMISSION refusals (ADOPTION %d)", what, h.Recent.Admission, h.Recent.Adoption)
		}
		if errors.Is(err, ErrSharedFailClosedNotReady) || errors.Is(err, ErrSharedFailClosedUnknown) || h.State == SharedFailClosedNotReady || h.State == SharedFailClosedUnknown {
			t.Errorf("%s: node fail-closed %v (%v), recent %+v", what, h.State, err, h.Recent)
		}
		if err := e.node.Ready(e.gc()); err != nil {
			t.Errorf("%s: node Ready: %v", what, err)
		}
	}

	// The neighbour: Strict, adopted, then running its allowed execs until
	// the end of the test.
	nb := start(nil, "/h/k", "execs", "/w/go", "/w/stop")
	ns, err := e.bind(nb)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ns.Publish(e.ctx, strict("neighbour")); err != nil {
		t.Fatalf("neighbour adoption: %v", err)
	}
	touch(nb, "go")

	own := []string{AdoptionRefusedIdentity, AdoptionThreadExited, AdoptionCloneRefused, AdoptionRootRefused, AdoptionUserNamespaceNotHost}
	forks := strconv.Itoa(ownForks)
	unconfined := []string{"--security-opt", "seccomp=unconfined", "--security-opt", "apparmor=unconfined"}
	for _, tc := range []struct {
		name  string
		flags []string
		args  []string
		want  []string // the reasons this case may end in
	}{
		{"identity", nil, []string{"/h/k", "forks", "/w/go", forks, "child"}, []string{AdoptionRefusedIdentity}},
		{"userns", unconfined, []string{"/h/k", "forks", "/w/go", forks, "userns"}, []string{AdoptionUserNamespaceNotHost}},
		{"chroot", nil, []string{"/bin/sh", "-c", "mkdir -p /w/r/h /w/r/w && cp /h/k /w/r/h/k && exec /bin/chroot /w/r /h/k forks /w/go " + forks}, []string{AdoptionRootRefused}},
		{"busy", nil, []string{"/h/k", "forks", "/w/go", forks, "busy"}, []string{AdoptionRefusedIdentity, AdoptionCloneRefused, AdoptionThreadExited, AdoptionRefusedFinish, AdoptionRefusedTask}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				c    *anchorRootContainer
				s    *BindingSession
				slot uint32
			)
			// A busy init can be caught with no fork in flight: that
			// adoption is right to succeed, so the case starts over.
			for attempt := 1; ; attempt++ {
				c = start(tc.flags, tc.args...)
				if s, err = e.bind(c); err != nil {
					t.Fatal(err)
				}
				slot = s.Inspect().RouteSlot
				if _, err = s.Publish(e.ctx, strict(tc.name)); err != nil || tc.name != "busy" || attempt == 5 {
					break
				}
				t.Logf("busy: attempt %d adopted with no fork in flight; again", attempt)
				e.release(s, slot, c)
			}
			var refused *ErrSharedAdoptionRefused
			if !errors.As(err, &refused) || refused.Audit || !slices.Contains(tc.want, refused.Reason) {
				t.Fatalf("Publish: %v, want a Strict refusal in %v", err, tc.want)
			}
			// A busy fork can land between pass 1 and finish unrefused, or
			// a listed task can exit before its adoption: a task that
			// appeared unadopted (finish refused) or a task the adoption
			// refused is a node reason, outside the container's own
			// conditions.
			isOwn := slices.Contains(own, refused.Reason)
			if refused.Own != isOwn {
				t.Errorf("%s refusal: kernel marker own=%v, want %v: %v", refused.Reason, refused.Own, isOwn, refused)
			}
			adoption0, admission0 := rate(FailClosedRateAdoption), rate(FailClosedRateAdmission)
			touch(c, "go")
			ok, fail := result(c, "FORKS")
			// Let the witness poll the window that holds the refusals.
			time.Sleep(2 * SharedFailClosedPollInterval)
			adoption, admission := rate(FailClosedRateAdoption)-adoption0, rate(FailClosedRateAdmission)-admission0
			t.Logf("%s: %s, forks ok=%d fail=%d, ADOPTION +%d, ADMISSION +%d", tc.name, refused.Reason, ok, fail, adoption, admission)
			if ok != 0 || fail != ownForks {
				t.Errorf("%s: the refused Strict container forked %d of %d times", tc.name, ok, ownForks)
			}
			if !isOwn {
				nodeReason = true
				if admission < uint64(fail) || adoption != 0 {
					t.Errorf("%s: node reason %s: ADOPTION +%d, ADMISSION +%d; want each of the %d refused forks in ADMISSION only", tc.name, refused.Reason, adoption, admission, fail)
				}
				t.Logf("%s: node reason %s, counted in the node rate; Ready not judged from here", tc.name, refused.Reason)
				e.release(s, slot, c)
				return
			}
			if adoption < uint64(fail) || admission != 0 {
				t.Errorf("%s: ADOPTION +%d, ADMISSION +%d; want each of the %d refused forks in ADOPTION only", tc.name, adoption, admission, fail)
			}
			ready(tc.name)
			e.release(s, slot, c)
		})
	}

	// The neighbour ran its allowed execs throughout, none refused.
	touch(nb, "stop")
	ok, fail := result(nb, "EXECS")
	t.Logf("neighbour: execs ok=%d fail=%d", ok, fail)
	if ok == 0 || fail != 0 {
		t.Errorf("neighbour: %d allowed execs ran, %d refused or failed", ok, fail)
	}
	if !nodeReason {
		ready("end")
	}
	e.release(ns, ns.Inspect().RouteSlot, nb)
}

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build enforce_exec_shared_qualification

package fullruntime

import (
	"errors"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestSharedNodeRefusedAdoptionHealthAttached (VM only, the environment and
// the g19pkginjf128 twin of TestSharedNodeFailClosedInjectAttached): a
// container whose adoption was refused as AdoptionIdentity (its init has a
// child before the binding, as after an agent restart) retries forks and
// execs beside a healthy Strict container.
//   - each refused fork (bash 254) and exec (126) is one ADOPTION, and moves no
//     other class and no attempt;
//   - the node is Degraded, never NotReady, also when nothing else ever ran;
//   - the healthy container runs on;
//   - injected ADMISSION faults of the healthy container still make the node
//     NotReady, with their full rate, while the refused container retries.
//   - the next container of the refused one's slot is served, and its own
//     ADMISSION fault counts as ADMISSION.
func TestSharedNodeRefusedAdoptionHealthAttached(t *testing.T) {
	cfg := sharedFCConfigFromEnv(t)
	f := sharedFCStart(t, cfg, "refused-adoption", 2, nil)
	path := f.cgroup("orphan")
	init := startSharedPipeInit(t, path, "ig15-g019-m4-orphan-init")
	if _, code, err := init.run(f.ctx, "sleep 600 >/dev/null 2>&1 &"); err != nil || code != 0 {
		t.Fatalf("early fork: %d %v", code, err)
	}
	s := f.bind(init)
	_, err := s.Publish(f.ctx, sharedM4Strict("orphan"))
	var refused *ErrSharedAdoptionRefused
	if !errors.As(err, &refused) || refused.Reason != AdoptionRefusedIdentity {
		t.Fatalf("publish: %v, want an AdoptionIdentity refusal", err)
	}
	slot := s.Inspect().RouteSlot
	if a := f.anchor(slot); a.State.Phase != 2 || a.Adopting != 2 || a.State.Class != 2 {
		t.Fatalf("route %+v, want ACTIVE, Strict and adopting 2 (AdoptionIdentity)", a)
	}

	// A host task joins the cgroup, then forks, or execs in place.
	try := func(fork bool) (int, string) {
		script, want := `echo $$ > "$1/cgroup.procs" || exit 99; /bin/true`, "Operation not permitted"
		if fork {
			script, want = script+`; exit $?`, "fork"
		}
		out, err := exec.Command("/bin/bash", "-c", script, "ig15-g019-m4-orphan", path).CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || !strings.Contains(string(out), want) {
			return 0, string(out)
		}
		return exit.ExitCode(), string(out)
	}
	const n = 20
	rates, attempts := sharedFailClosedCells(t, f.gc), sharedM4ReadWitness(t, f.gc).attempts
	for range n {
		if code, out := try(true); code != 254 {
			t.Fatalf("fork in the refused container exited %d, want 254: %q", code, out)
		}
		if code, out := try(false); code != 126 {
			t.Fatalf("exec in the refused container exited %d, want 126: %q", code, out)
		}
	}
	after := sharedFailClosedCells(t, f.gc)
	for i := range after {
		want := rates[i]
		if i == FailClosedRateAdoption {
			want += 2 * n
		}
		if after[i] != want {
			t.Fatalf("%d refused forks and execs moved the witness %v -> %v, want exactly %d ADOPTION", 2*n, rates, after, 2*n)
		}
	}
	if got := sharedM4ReadWitness(t, f.gc).attempts; got != attempts {
		t.Fatalf("refused forks and execs counted attempts %v -> %v", attempts, got)
	}
	time.Sleep(2 * cfg.interval) // a sample that has all of them
	h := f.requireHealth("only the refused container", SharedFailClosedDegraded)
	if h.Recent.Adoption != 2*n || h.Attempts != [FailClosedRateAttempts]uint64{} {
		t.Fatalf("only the refused container: %+v, want %d ADOPTION and no attempt", h, 2*n)
	}

	// It keeps retrying from here on.
	stop := make(chan struct{})
	var busy sync.WaitGroup
	stopBusy := sync.OnceFunc(func() { close(stop); busy.Wait() })
	defer stopBusy()
	for w := range 4 {
		busy.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if code, out := try(w%2 == 0); code != 254 && code != 126 {
					t.Errorf("the busy refused container was not refused: %d %q", code, out)
					return
				}
			}
		})
	}
	births := func(count int) map[int]int {
		exits := map[int]int{}
		for sent := 0; sent < count; sent += 5 {
			for _, e := range f.helper.round(t, "FORKN:%d:0\n", 5) {
				exits[e.code]++
			}
		}
		return exits
	}
	if exits := births(500); exits[0] != 500 {
		t.Fatalf("healthy container beside the busy one: exits %v", exits)
	}
	// Enough refusals that, counted as attempts, they would hide the faults
	// below: 5 of 1010 attempts is 0.5%, 5 of 5000 is not above 0.1%.
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if h = f.requireHealth("busy", SharedFailClosedDegraded); h.Counters[FailClosedRateAdoption] >= 5000 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d refusals", h.Counters[FailClosedRateAdoption])
		}
	}
	admission := sharedFCKinds["exec-admission"]
	f.injectorSet(admission, 1)
	exits := births(5)
	f.injectorSet(admission, 0)
	if exits[77] != 5 {
		t.Fatalf("injected admission exits %v, want 5 refused (77)", exits)
	}
	time.Sleep(2 * cfg.interval)
	h = f.requireHealth("injected ADMISSION beside the busy container", SharedFailClosedNotReady)
	stopBusy()
	if h.Sustained.Admission != 5 || h.Sustained.Total != 0 {
		t.Fatalf("injected ADMISSION: %+v, want Admission 5, Total 0", h.Sustained)
	}
	// The next container of the same slot: its own ADMISSION fault counts as
	// ADMISSION, nothing of the refused adoption is left.
	init.stop()
	sharedM4KillCgroup(path)
	f.waitEmpty(path)
	f.waitReleased(slot, init.ino)
	next := startSharedPipeInit(t, f.cgroup("next"), "ig15-g019-m4-next-init")
	ns := f.bind(next)
	if _, err := ns.Publish(f.ctx, sharedM4Strict("next")); err != nil {
		t.Fatalf("publish the next container: %v", err)
	}
	if a := f.anchor(slot); ns.Inspect().RouteSlot != slot || a.Adopting != 0 || a.State.Cgroup != next.ino {
		t.Fatalf("next container on slot %d, route %+v, want slot %d served", ns.Inspect().RouteSlot, a, slot)
	}
	if out, code, err := next.run(f.ctx, "/bin/true"); err != nil || code != 0 {
		t.Fatalf("next container: %q %d %v", out, code, err)
	}
	rates = sharedFailClosedCells(t, f.gc)
	birth := sharedFCKinds["birth-admission"]
	f.injectorSet(birth, 1)
	out, code, err := next.run(f.ctx, "/bin/true")
	f.injectorSet(birth, 0)
	after = sharedFailClosedCells(t, f.gc)
	// bash exits when its fork is refused: no answer.
	if err == nil && code == 0 || after[FailClosedRateAdmission] != rates[FailClosedRateAdmission]+1 || after[FailClosedRateAdoption] != rates[FailClosedRateAdoption] {
		t.Fatalf("injected fork ADMISSION on the reused slot: %q %d %v, cells %v -> %v, want one more ADMISSION only", out, code, err, rates, after)
	}
	t.Logf("REFUSED ADOPTION slot %d: Sustained %+v counters %v attempts %v", slot, h.Sustained, h.Counters, h.Attempts)
}

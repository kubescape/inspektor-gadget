// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package restartfence

import (
	"errors"
	"testing"
)

// classChangeRow is a Strict-fallback pod with a Strict child (10), an Audit
// child (20) and an Off child (30), accounted to incarnation 3.
func classChangeRow(t *testing.T) podRow {
	t.Helper()
	row := accountingRow(t)
	row.Revision = 5
	return row
}

func childRef(c podChild) ChildRef { return ChildRef{ID: c.CgroupID, Identity: c.Identity} }

func weakenOp(child ChildRef, incarnation, generation uint64) func(*podRow) error {
	return func(row *podRow) error {
		entry, err := row.child(child)
		if err != nil {
			return err
		}
		return weakenPodChild(entry, incarnation, generation)
	}
}

func strengthenOp(child ChildRef) func(*podRow) error {
	return func(row *podRow) error {
		entry, err := row.child(child)
		if err != nil {
			return err
		}
		return strengthenPodChild(row, entry)
	}
}

func TestCommitClassWeaken(t *testing.T) {
	const incarnation, generation = 4, 9
	for _, tc := range []struct {
		name      string
		setup     func(*podRow)
		child     int
		unchanged bool
	}{
		{"bound strict", func(r *podRow) {
			if err := movePodChild(&r.Children[0], incarnation, 7); err != nil {
				t.Fatal(err)
			}
		}, 0, false},
		{"strict bound to an older incarnation", func(r *podRow) {
			if err := movePodChild(&r.Children[0], 3, 7); err != nil {
				t.Fatal(err)
			}
		}, 0, false},
		{"unbound strict (rollback)", func(*podRow) {}, 0, false},
		{"audit strengthened in place then rolled back", func(r *podRow) {
			if err := movePodChild(&r.Children[1], incarnation, generation); err != nil {
				t.Fatal(err)
			}
			if err := strengthenPodChild(r, &r.Children[1]); err != nil {
				t.Fatal(err)
			}
		}, 1, false},
		{"audit (same as move)", func(*podRow) {}, 1, false},
		{"audit already bound (retry)", func(r *podRow) {
			if err := movePodChild(&r.Children[1], incarnation, generation); err != nil {
				t.Fatal(err)
			}
		}, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := classChangeRow(t)
			tc.setup(&old)
			target := old.Children[tc.child]
			next, err := mutatedPodRow(old, true, old.ref(99), weakenOp(childRef(target), incarnation, generation))
			if err != nil {
				t.Fatal(err)
			}
			if tc.unchanged && next != old {
				t.Fatalf("retried weaken changed the row: %+v, was %+v", next.Children[tc.child], target)
			}
			got := next.Children[tc.child]
			if childMode(got) != Audit || got.BoundSections != execSection || got.Owner != incarnation ||
				got.Generation != generation || got.AccountedIncarnation != incarnation ||
				got.CgroupID != target.CgroupID || got.Identity != target.Identity {
				t.Fatalf("weakened child %+v", got)
			}
			// Siblings and the pod fallback are unchanged.
			for i := range next.Children {
				if i != tc.child && next.Children[i] != old.Children[i] {
					t.Fatalf("sibling %d changed", i)
				}
			}
			if podFallback(&next) != Strict || next.StrictSections != old.StrictSections || next.AuditSections != old.AuditSections ||
				next.FallbackAccountedIncarnation != old.FallbackAccountedIncarnation || next.ChildCount != old.ChildCount {
				t.Fatal("weaken changed the pod fallback or census")
			}
			if err := verifyStoredPodAccounting(99, &next, incarnation); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCommitClassWeakenRefusals(t *testing.T) {
	row := classChangeRow(t)
	strict, off := row.Children[0], row.Children[2]
	for _, tc := range []struct {
		name                    string
		ref                     PodRef
		exists                  bool
		child                   ChildRef
		incarnation, generation uint64
		stale                   bool
	}{
		{"off child", row.ref(99), true, childRef(off), 4, 9, false},
		{"generation zero", row.ref(99), true, childRef(strict), 4, 0, false},
		{"zero incarnation", row.ref(99), true, childRef(strict), 0, 9, false},
		{"retired incarnation", row.ref(99), true, childRef(strict), retired, 9, false},
		{"stale revision", PodRef{ID: 99, UIDHash: row.UIDHash, Revision: row.Revision - 1}, true, childRef(strict), 4, 9, true},
		{"other pod UID", PodRef{ID: 99, UIDHash: row.UIDHash + 1, Revision: row.Revision}, true, childRef(strict), 4, 9, true},
		{"absent pod", row.ref(99), false, childRef(strict), 4, 9, true},
		{"child of another pod", row.ref(99), true, ChildRef{ID: 77, Identity: 177}, 4, 9, true},
		{"reused cgroup ID", row.ref(99), true, ChildRef{ID: strict.CgroupID, Identity: strict.Identity + 1}, 4, 9, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := mutatedPodRow(row, tc.exists, tc.ref, weakenOp(tc.child, tc.incarnation, tc.generation))
			if err == nil {
				t.Fatal("weaken accepted")
			}
			if tc.stale != errors.Is(err, ErrStalePod) {
				t.Fatalf("error %v, stale %v", err, tc.stale)
			}
			if tc.stale {
				return
			}
			// A refused weaken leaves the row as it was, also when the
			// operation runs on the row in place.
			direct := row
			if err := weakenOp(tc.child, tc.incarnation, tc.generation)(&direct); err == nil || direct != row {
				t.Fatalf("refused weaken changed the row in place: %v", err)
			}
		})
	}
	// The exported operation refuses generation zero before any I/O and a
	// closed handle afterwards.
	f := &Fence{}
	if _, err := f.CommitClassWeaken(row.ref(99), childRef(strict), 0); err == nil {
		t.Fatal("generation zero accepted")
	}
	if _, err := f.CommitClassWeaken(row.ref(99), childRef(strict), 9); err == nil {
		t.Fatal("closed handle accepted")
	}
}

func TestStrengthenChildKeepsHandover(t *testing.T) {
	old := classChangeRow(t)
	if err := movePodChild(&old.Children[1], 4, 9); err != nil {
		t.Fatal(err)
	}
	audit := old.Children[1]
	next, err := mutatedPodRow(old, true, old.ref(99), strengthenOp(childRef(audit)))
	if err != nil {
		t.Fatal(err)
	}
	got := next.Children[1]
	if childMode(got) != Strict || got.BoundSections != execSection || got.Owner != audit.Owner ||
		got.Generation != audit.Generation || got.AccountedIncarnation != audit.AccountedIncarnation {
		t.Fatalf("strengthened child %+v, was %+v", got, audit)
	}
	if next.Children[0] != old.Children[0] || next.Children[2] != old.Children[2] || podFallback(&next) != Strict {
		t.Fatal("strengthen changed a sibling or the fallback")
	}
	if err := verifyStoredPodAccounting(99, &next, 4); err != nil {
		t.Fatal(err)
	}
	// A Strict child is left as it is.
	again, err := mutatedPodRow(next, true, next.ref(99), strengthenOp(childRef(got)))
	if err != nil || again != next {
		t.Fatalf("repeated strengthen changed the row: %v", err)
	}
	// The attested Strict commit then moves it as before.
	if err := movePodChild(&next.Children[1], 4, 10); err != nil || childMode(next.Children[1]) != Strict || next.Children[1].Generation != 10 {
		t.Fatalf("move after in-place strengthen: %v", err)
	}
	if err := verifyStoredPodAccounting(99, &next, 4); err != nil {
		t.Fatal(err)
	}
	// An unbound Audit child becomes Strict and stays unbound.
	unbound := classChangeRow(t)
	before := unbound.Children[1]
	strengthened, err := mutatedPodRow(unbound, true, unbound.ref(99), strengthenOp(childRef(before)))
	if err != nil {
		t.Fatal(err)
	}
	if got := strengthened.Children[1]; childMode(got) != Strict || got.BoundSections != 0 || got.Owner != 0 ||
		got.Generation != 0 || got.AccountedIncarnation != before.AccountedIncarnation {
		t.Fatalf("strengthened unbound child %+v, was %+v", got, before)
	}
	if err := verifyStoredPodAccounting(99, &strengthened, 4); err != nil {
		t.Fatal(err)
	}
}

func TestStrengthenChildRefusals(t *testing.T) {
	row := classChangeRow(t)
	audit, off := row.Children[1], row.Children[2]
	auditFallback := podRow{UIDHash: 8}
	if err := mergeCensus(&auditFallback, []podChild{testPodChild(t, 20, Audit)}, Audit, 3); err != nil {
		t.Fatal(err)
	}
	auditFallback.Revision = 2
	if err := verifyPodRow(&auditFallback); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		row   podRow
		ref   PodRef
		child ChildRef
		stale bool
	}{
		{"audit fallback", auditFallback, auditFallback.ref(99), childRef(auditFallback.Children[0]), false},
		{"off child", row, row.ref(99), childRef(off), false},
		{"stale revision", row, PodRef{ID: 99, UIDHash: row.UIDHash, Revision: row.Revision + 1}, childRef(audit), true},
		{"child of another pod", row, row.ref(99), ChildRef{ID: 77, Identity: 177}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := mutatedPodRow(tc.row, true, tc.ref, strengthenOp(tc.child))
			if err == nil {
				t.Fatal("strengthen accepted")
			}
			if tc.stale != errors.Is(err, ErrStalePod) {
				t.Fatalf("error %v, stale %v", err, tc.stale)
			}
			if tc.stale {
				return
			}
			direct := tc.row
			if err := strengthenOp(tc.child)(&direct); err == nil || direct != tc.row {
				t.Fatalf("refused strengthen changed the row in place: %v", err)
			}
		})
	}
	if _, err := (&Fence{}).StrengthenChild(row.ref(99), childRef(audit)); err == nil {
		t.Fatal("closed handle accepted")
	}
}

// The census keeps its rule: a handed-over Audit child is strengthened only
// after a refence, and never weakened. StrengthenChild does not relax it.
func TestCensusStrengtheningStillRequiresRefence(t *testing.T) {
	row := classChangeRow(t)
	if err := movePodChild(&row.Children[1], 4, 9); err != nil {
		t.Fatal(err)
	}
	wanted := []podChild{testPodChild(t, 20, Strict)}
	next := row
	if err := mergeCensus(&next, wanted, Strict, 4); err == nil || next != row {
		t.Fatalf("census strengthened a handed-over child: %v", err)
	}
	if err := refencePodChild(&next.Children[1]); err != nil {
		t.Fatal(err)
	}
	if err := mergeCensus(&next, wanted, Strict, 4); err != nil || childMode(next.Children[1]) != Strict || next.Children[1].BoundSections != 0 {
		t.Fatalf("refenced census strengthening: %v", err)
	}
	// After an in-place strengthen, a Strict census is a no-op and an Audit
	// census is refused until CommitClassWeaken.
	inPlace := row
	if err := strengthenPodChild(&inPlace, &inPlace.Children[1]); err != nil {
		t.Fatal(err)
	}
	before := inPlace
	if err := mergeCensus(&inPlace, wanted, Strict, 4); err != nil || inPlace != before {
		t.Fatalf("Strict census after in-place strengthen: %v", err)
	}
	if err := mergeCensus(&inPlace, []podChild{testPodChild(t, 20, Audit)}, Strict, 4); err == nil || inPlace != before {
		t.Fatalf("census weakened an in-place strengthened child: %v", err)
	}
	if err := weakenPodChild(&inPlace.Children[1], 4, 9); err != nil {
		t.Fatal(err)
	}
	if err := mergeCensus(&inPlace, []podChild{testPodChild(t, 20, Audit)}, Strict, 4); err != nil {
		t.Fatalf("Audit census after the weaken: %v", err)
	}
	if err := verifyStoredPodAccounting(99, &inPlace, 4); err != nil {
		t.Fatal(err)
	}
}

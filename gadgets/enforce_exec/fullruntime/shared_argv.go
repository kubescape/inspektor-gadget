// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"encoding/binary"
	"fmt"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/spf13/viper"
	"golang.org/x/sys/unix"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

// Argv facts (SUB-10871, full/shared_pass_argv.h): a product object with
// SharedArgvAnnotation judges argv predicates. The first bprm_check pass of
// a binding whose policy has an argv rule reads the caller's argv (native
// execve/execveat, at most 64 arguments and 4096 bytes with their NULs);
// past a bound, on a failed read, on an interpreter pass and on a compat,
// x32 or kernel-initiated exec argv is UNKNOWN (Strict denies a decision
// that needs it, Audit records it). A decision that used argv is checked at
// bprm_committed_creds against the kernel's copy of argv in the new image;
// a difference or a failed read kills the task under Strict and is recorded
// under Audit.

// SharedArgvAnnotation is the image annotation advertising argv facts
// ("1"): the object carries ArgvStatsMap and sharedArgvJudgedMap. The image
// metadata sets it from the object, and admission requires it exactly when
// the object carries both maps.
const SharedArgvAnnotation = "enforce-exec-shared-argv"

const (
	ArgvStatsMap        = "opaque_real_argv_stats"
	ArgvStats           = 14
	sharedArgvJudgedMap = "se_argv_judged"
	// struct se_argv_judged: bprm, invocation; state, exec_class, argc,
	// bytes; offsets[64]; judged[4097]; copy[4097]; padded to 8 (BTF 8488).
	sharedArgvJudgedBytes = 8488
	// SE_FACT_ARGV of se_snapshot_metadata.fact_flags.
	sharedFactFlagArgv = 1
)

var sharedArgvMaps = []string{ArgvStatsMap, sharedArgvJudgedMap}

// sharedHasArgvMaps reports whether resources carry either argv map. An image
// without both is one built before argv facts: admission checks it without
// the pair (validateSharedProductManifest, validateSharedProductControl).
// A partial pair counts as present, so the missing map is refused.
func sharedHasArgvMaps(resources *operators.NativeResources) bool {
	for _, name := range sharedArgvMaps {
		if _, ok := resources.Maps[name]; ok {
			return true
		}
	}
	return false
}

// Cells of ArgvStatsMap (SE_AV_STAT_* in full/shared_pass_argv.h).
const (
	ArgvRead        = iota // first passes of an argv binding whose argv was read
	ArgvOverCount          // more than 64 arguments: UNKNOWN
	ArgvOverBytes          // more than 4096 bytes: UNKNOWN
	ArgvReadFault          // a failed read of the caller's argv: UNKNOWN
	ArgvABI                // compat, x32 or kernel-initiated exec: UNKNOWN
	ArgvStore              // no task storage for the commit check: UNKNOWN
	ArgvInterp             // interpreter passes of an argv binding: UNKNOWN
	ArgvArmed              // decisions that used argv: commit check armed
	ArgvArmFailed          // the check could not be armed: the pass failed closed
	ArgvVerified           // commit checks that matched
	ArgvChanged            // commit checks that found a different argv
	ArgvVerifyFault        // commit checks that could not read the kernel's argv
	ArgvKilled             // Strict tasks killed by a failed commit check
	ArgvKillFailed         // Strict kills that failed: the node is NotReady
)

// SharedArgvHealth is the argv witness of the window from node start to the
// latest health check. The UNKNOWN reasons and the commit check results are
// policy outcomes any workload can produce; only a failed Strict kill is an
// enforcement fault (NotReady).
type SharedArgvHealth struct {
	Read, OverCount, OverBytes, ReadFault, ABI, Store, Interp,
	Armed, ArmFailed, Verified, Changed, VerifyFault, Killed, KillFailed uint64
}

var sharedArgvStats = operators.NativeMapResource{
	Type: uint32(ebpf.Array), KeySize: 4, ValueSize: 8, MaxEntries: ArgvStats, Flags: unix.BPF_F_RDONLY,
}

var sharedArgvJudged = operators.NativeMapResource{
	Type: uint32(ebpf.TaskStorage), KeySize: 4, ValueSize: sharedArgvJudgedBytes, Flags: unix.BPF_F_NO_PREALLOC,
}

// sharedArgvOf is the image's argv capability: the annotation is "1"
// exactly when the object carries both argv maps, in their exact shapes,
// and absent exactly when it carries neither.
func sharedArgvOf(metadata *viper.Viper, resources *operators.NativeResources) (bool, error) {
	argv, err := sharedAnnotatedCapability(metadata, resources, SharedArgvAnnotation, sharedArgvMaps, nil)
	if err != nil || !argv {
		return argv, err
	}
	if m := resources.Maps[ArgvStatsMap]; m != sharedArgvStats {
		return false, fmt.Errorf("shared image map %s is %+v, requires %+v", ArgvStatsMap, m, sharedArgvStats)
	}
	if m := resources.Maps[sharedArgvJudgedMap]; m != sharedArgvJudged {
		return false, fmt.Errorf("shared image map %s is %+v, requires per-task storage %+v", sharedArgvJudgedMap, m, sharedArgvJudged)
	}
	return true, nil
}

// SupportsArgv reports whether the admitted shared image advertises argv
// facts (SharedArgvAnnotation). Without it a policy with an argv predicate
// is refused (ErrSharedPredicateUnsupported).
func (n *NodeEnforcer) SupportsArgv() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.host != nil && n.host.claimed && n.host.argv
}

// sharedPolicyUsesArgv reports whether a rule or exception of p tests argv
// (Contains or Prefix).
func sharedPolicyUsesArgv(p *fullpolicy.Policy) bool {
	if p == nil {
		return false
	}
	uses := func(t fullpolicy.Target) bool {
		return t.Argv != nil && (len(t.Argv.Contains) != 0 || len(t.Argv.Prefix) != 0)
	}
	for _, r := range p.Rules {
		if uses(r.Target) {
			return true
		}
		for _, ex := range r.Except {
			if uses(ex.Target) {
				return true
			}
		}
	}
	return false
}

// sharedPolicyFactFlags is se_snapshot_metadata.fact_flags for p.
func sharedPolicyFactFlags(p *fullpolicy.Policy) uint32 {
	if sharedPolicyUsesArgv(p) {
		return sharedFactFlagArgv
	}
	return 0
}

type sharedArgvStatsRead func() ([ArgvStats]uint64, error)

// borrowSharedArgvStats reads the witness through the map handle the eBPF
// operator published; the operator owns it.
func borrowSharedArgvStats(gc operators.GadgetContext) (sharedArgvStatsRead, error) {
	value, _ := gc.GetVar(operators.MapPrefix + ArgvStatsMap)
	m, _ := value.(*ebpf.Map)
	if m == nil {
		return nil, fmt.Errorf("shared candidate map %s was not published", ArgvStatsMap)
	}
	return func() ([ArgvStats]uint64, error) {
		var out [ArgvStats]uint64
		for i := range out {
			raw, err := m.LookupBytes(uint32(i))
			if err != nil || len(raw) != 8 {
				return out, fmt.Errorf("%s[%d]: %d bytes: %w", ArgvStatsMap, i, len(raw), err)
			}
			out[i] = binary.LittleEndian.Uint64(raw)
		}
		return out, nil
	}, nil
}

// sharedLiveArgvStats is node health over the argv witness: a failed Strict
// kill (the task the commit check refused may have run) and an unreadable or
// backwards witness are sticky NotReady faults; the other counts are
// reported only.
type sharedLiveArgvStats struct {
	read     sharedArgvStatsRead
	baseline [ArgvStats]uint64
	previous [ArgvStats]uint64
	mu       sync.Mutex
	last     SharedArgvHealth
	fault    error // sticky
	closed   bool
}

func (f *sharedLiveArgvStats) check() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fault != nil || f.closed {
		return f.fault
	}
	now, err := f.read()
	if err != nil {
		f.fault = fmt.Errorf("shared argv witness unknown, node not ready: %w", err)
		return f.fault
	}
	var d [ArgvStats]uint64
	for i := range now {
		if now[i] < f.previous[i] {
			f.fault = fmt.Errorf("shared argv witness unknown, node not ready: counter %d moved backwards (%d -> %d)", i, f.previous[i], now[i])
			return f.fault
		}
		d[i] = now[i] - f.baseline[i]
	}
	f.previous = now
	f.last = SharedArgvHealth{
		Read: d[ArgvRead], OverCount: d[ArgvOverCount], OverBytes: d[ArgvOverBytes], ReadFault: d[ArgvReadFault],
		ABI: d[ArgvABI], Store: d[ArgvStore], Interp: d[ArgvInterp], Armed: d[ArgvArmed], ArmFailed: d[ArgvArmFailed],
		Verified: d[ArgvVerified], Changed: d[ArgvChanged], VerifyFault: d[ArgvVerifyFault],
		Killed: d[ArgvKilled], KillFailed: d[ArgvKillFailed],
	}
	// The baseline is the node start, so a kill failure before this node
	// started is not this node's.
	if f.last.KillFailed != 0 {
		f.fault = fmt.Errorf("shared argv commit check: %d Strict kills failed, node not ready", f.last.KillFailed)
	}
	return f.fault
}

func (f *sharedLiveArgvStats) report() (SharedArgvHealth, error) {
	_ = f.check()
	// The counts and the fault are read under one lock: a check between
	// the two would pair new counts with an older error.
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.last, f.fault
}

func (f *sharedLiveArgvStats) close() {
	_ = f.check()
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
}

// newLiveArgvStats opens the argv window of an admitted object (nil, nil
// for an object without argv facts).
func (n *NodeEnforcer) newLiveArgvStats(gc operators.GadgetContext, admitted *operators.NativeResources) (*sharedLiveArgvStats, error) {
	if admitted == nil {
		return nil, nil
	}
	if _, ok := admitted.Maps[ArgvStatsMap]; !ok {
		return nil, nil
	}
	borrow := n.host.argvStats
	if borrow == nil {
		borrow = borrowSharedArgvStats
	}
	read, err := borrow(gc)
	if err != nil || read == nil {
		return nil, fmt.Errorf("shared argv witness unavailable: %w", err)
	}
	baseline, err := read()
	if err != nil {
		return nil, fmt.Errorf("shared argv witness unreadable: %w", err)
	}
	return &sharedLiveArgvStats{read: read, baseline: baseline, previous: baseline}, nil
}

// ArgvHealth reports the argv witness of the live node since its start.
// A failed Strict kill and an unreadable witness are sticky faults, also
// carried by Ready. ErrSharedNativeUnavailable without a live object
// carrying argv facts.
func (n *NodeEnforcer) ArgvHealth() (SharedArgvHealth, error) {
	n.mu.Lock()
	var argv *sharedLiveArgvStats
	if n.host != nil && n.host.live != nil {
		argv = n.host.live.argv
	}
	n.mu.Unlock()
	if argv == nil {
		return SharedArgvHealth{}, ErrSharedNativeUnavailable
	}
	return argv.report()
}

// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

package fullruntime

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/spf13/viper"

	"github.com/inspektor-gadget/inspektor-gadget/gadgets/enforce_exec/fullpolicy"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

// TestSharedArgvStatsCells pins the witness cells against the kernel enum
// (full/shared_pass_argv.h) and the map against the product source.
func TestSharedArgvStatsCells(t *testing.T) {
	header := squashSpace(mustRead(t, "../full/shared_pass_argv.h"))
	names := []string{
		"SE_AV_STAT_READ = 0", "SE_AV_STAT_COUNT", "SE_AV_STAT_BYTES", "SE_AV_STAT_FAULT", "SE_AV_STAT_ABI",
		"SE_AV_STAT_STORE", "SE_AV_STAT_INTERP", "SE_AV_STAT_ARMED", "SE_AV_STAT_ARM_FAILED", "SE_AV_STAT_VERIFIED",
		"SE_AV_STAT_CHANGED", "SE_AV_STAT_VERIFY_FAULT", "SE_AV_STAT_KILLED", "SE_AV_STAT_KILL_FAILED", "SE_AV_STATS",
	}
	if len(names) != ArgvStats+1 {
		t.Fatalf("%d names for %d cells", len(names), ArgvStats)
	}
	at := 0
	for i, name := range names {
		next := strings.Index(header[at:], squashSpace(name))
		if next < 0 {
			t.Fatalf("cell %d %s missing or out of order in shared_pass_argv.h", i, name)
		}
		at += next + len(squashSpace(name))
	}
	source := squashSpace(mustRead(t, "bpf/opaque_real_owner_child_candidate.bpf.c"))
	for _, want := range []string{
		fmt.Sprintf("__uint(max_entries, SE_AV_STATS);\n\t__uint(map_flags, BPF_F_RDONLY);\n\t__type(key, __u32);\n\t__type(value, __u64);\n} %s SEC(\".maps\");", ArgvStatsMap),
		fmt.Sprintf("__uint(type, BPF_MAP_TYPE_TASK_STORAGE);\n\t__uint(map_flags, BPF_F_NO_PREALLOC);\n\t__type(key, int);\n\t__type(value, struct se_argv_judged);\n} %s SEC(\".maps\");", sharedArgvJudgedMap),
	} {
		if !strings.Contains(source, squashSpace(want)) {
			t.Fatalf("product source lacks %q", want)
		}
	}
	// The event reason bits.
	event := squashSpace(mustRead(t, "../full/shared_verdict_event.h"))
	for name, bit := range map[string]uint32{
		"SE_VERDICT_ARGV_OVER_COUNT": SharedVerdictArgvOverCount, "SE_VERDICT_ARGV_OVER_BYTES": SharedVerdictArgvOverBytes,
		"SE_VERDICT_ARGV_READ_FAULT": SharedVerdictArgvReadFault, "SE_VERDICT_ARGV_INTERP": SharedVerdictArgvInterp,
		"SE_VERDICT_ARGV_ABI": SharedVerdictArgvABI, "SE_VERDICT_ARGV_STORE": SharedVerdictArgvStore,
		"SE_VERDICT_ARGV_CHANGED": SharedVerdictArgvChanged, "SE_VERDICT_ARGV_VERIFY_FAULT": SharedVerdictArgvVerifyFault,
	} {
		if !strings.Contains(event, squashSpace(fmt.Sprintf("#define %s %#xU", name, bit))) {
			t.Errorf("%s is not %#x in shared_verdict_event.h", name, bit)
		}
	}
	// The metadata word and its only flag.
	snapshot := squashSpace(mustRead(t, "../full/shared_snapshot.h"))
	if !strings.Contains(snapshot, squashSpace(fmt.Sprintf("#define SE_FACT_ARGV %dU", sharedFactFlagArgv))) {
		t.Fatal("SE_FACT_ARGV differs from sharedFactFlagArgv")
	}
}

// TestSharedArgvOf: the annotation is "1" exactly when the object carries
// both argv maps in their exact shapes, and absent exactly when it carries
// neither.
func TestSharedArgvOf(t *testing.T) {
	full := func() *operators.NativeResources {
		return &operators.NativeResources{Maps: map[string]operators.NativeMapResource{
			ArgvStatsMap: sharedArgvStats, sharedArgvJudgedMap: sharedArgvJudged,
		}}
	}
	meta := func(v string) *viper.Viper {
		m := viper.New()
		if v != "" {
			m.Set("annotations."+SharedArgvAnnotation, v)
		}
		return m
	}
	wrong := full()
	w := wrong.Maps[sharedArgvJudgedMap]
	w.ValueSize--
	wrong.Maps[sharedArgvJudgedMap] = w
	half := full()
	delete(half.Maps, ArgvStatsMap)
	for _, c := range []struct {
		name       string
		annotation string
		resources  *operators.NativeResources
		want, err  bool
	}{
		{"advertised", "1", full(), true, false},
		{"neither", "", &operators.NativeResources{}, false, false},
		{"maps without annotation", "", full(), false, true},
		{"annotation without maps", "1", &operators.NativeResources{}, false, true},
		{"one map", "1", half, false, true},
		{"wrong shape", "1", wrong, false, true},
		{"bad value", "yes", full(), false, true},
	} {
		got, err := sharedArgvOf(meta(c.annotation), c.resources)
		if got != c.want || (err != nil) != c.err {
			t.Errorf("%s: %v, %v; want %v, error %v", c.name, got, err, c.want, c.err)
		}
	}
}

func TestSharedPolicyUsesArgv(t *testing.T) {
	rule := func(argv *fullpolicy.Argv) fullpolicy.Rule {
		r := sharedPredicateRule(SharedPredicateActorUID)
		r.Target.Argv = argv
		return r
	}
	yes := true
	stdin := rule(&fullpolicy.Argv{StdinIsPipe: &yes})
	contains := rule(&fullpolicy.Argv{Contains: []string{"-c"}})
	except := sharedPredicateRule(SharedPredicateActorUID)
	except.Except = []fullpolicy.Exception{{Target: fullpolicy.Target{Argv: &fullpolicy.Argv{Prefix: []string{"--x"}}}}}
	for _, c := range []struct {
		name string
		p    *fullpolicy.Policy
		want bool
	}{
		{"nil", nil, false},
		{"no argv", sharedPredicatePolicy(sharedPredicateRule(SharedPredicateActorUID)), false},
		{"stdin only", sharedPredicatePolicy(stdin), false},
		{"contains", sharedPredicatePolicy(stdin, contains), true},
		{"prefix in an exception", sharedPredicatePolicy(except), true},
	} {
		if got := sharedPolicyUsesArgv(c.p); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		want := uint32(0)
		if c.want {
			want = sharedFactFlagArgv
		}
		if got := sharedPolicyFactFlags(c.p); got != want {
			t.Errorf("%s: fact flags %#x, want %#x", c.name, got, want)
		}
	}
}

// TestSharedPublishArgvNeedsCapability: on a node started from an image built
// before argv facts (neither argv map, no annotation; the fake start reads
// the capability with sharedArgvOf and runs the product resource validator)
// a plain policy publishes and an argv policy is refused before any
// publisher command. A node started from the argv image publishes it.
func TestSharedPublishArgvNeedsCapability(t *testing.T) {
	plain := sharedPredicatePolicy(sharedPredicateRule(SharedPredicateActorUID))
	argv := sharedPredicatePolicy(sharedPredicateRule(SharedPredicateActorUID), sharedPredicateRule(SharedPredicateTargetArgv))

	pub := newSharedFakePublisher()
	n, _, a, _ := sharedStartPublishingNodeWith(t, pub, sharedProductPreArgvManifest())
	if n.SupportsArgv() {
		t.Fatal("SupportsArgv on an image without argv facts")
	}
	slot := a.Inspect().RouteSlot
	before := pub.publishes[slot]
	_, err := a.Publish(t.Context(), SharedBindingPolicy{Source: argv, Container: "app"})
	if !errors.Is(err, ErrSharedPredicateUnsupported) || !strings.Contains(err.Error(), SharedArgvAnnotation) {
		t.Fatalf("argv without the capability: %v", err)
	}
	if pub.publishes[slot] != before {
		t.Fatal("refused argv policy reached the publisher")
	}
	if _, err := a.Publish(t.Context(), SharedBindingPolicy{Source: plain, Container: "app"}); err != nil {
		t.Fatalf("plain policy on an image without argv facts: %v", err)
	}
	if pub.publishes[slot] == before {
		t.Fatal("plain policy did not reach the publisher")
	}

	pub = newSharedFakePublisher()
	n, _, a, _ = sharedStartPublishingNodeWith(t, pub, sharedProductExactManifest())
	if !n.SupportsArgv() {
		t.Fatal("SupportsArgv false on the argv image")
	}
	slot = a.Inspect().RouteSlot
	before = pub.publishes[slot]
	if _, err := a.Publish(t.Context(), SharedBindingPolicy{Source: argv, Container: "app"}); err != nil {
		t.Fatalf("argv with the capability: %v", err)
	}
	if pub.publishes[slot] == before {
		t.Fatal("argv policy did not reach the publisher")
	}
}

// TestSharedArgvPartialPairRefused: an object with one argv map and not the
// other is refused by the capability, the product manifest and the product
// map geometry, and a node does not start from it; an image with neither
// map passes the manifest and the geometry.
func TestSharedArgvPartialPairRefused(t *testing.T) {
	p := sharedProductTestProfile()
	control := sharedProductManifest(p)
	if err := validateSharedProductControl(p, control); err != nil {
		t.Fatalf("argv control manifest: %v", err)
	}
	neither := sharedProductManifest(p)
	for _, name := range sharedArgvMaps {
		delete(neither.Maps, name)
	}
	if err := validateSharedProductControl(p, neither); err != nil {
		t.Fatalf("control manifest without argv maps: %v", err)
	}
	if err := validateSharedProductManifest(sharedProductPreArgvManifest()); err != nil {
		t.Fatalf("product manifest without argv maps: %v", err)
	}
	for _, keep := range sharedArgvMaps {
		t.Run(keep, func(t *testing.T) {
			drop := func(r *operators.NativeResources) {
				for _, name := range sharedArgvMaps {
					if name != keep {
						delete(r.Maps, name)
					}
				}
			}
			c := sharedProductManifest(p)
			drop(c)
			if err := validateSharedProductControl(p, c); err == nil {
				t.Fatal("control geometry admitted a partial argv pair")
			}
			m := sharedProductExactManifest()
			drop(m)
			if err := validateSharedProductManifest(m); err == nil {
				t.Fatal("product manifest admitted a partial argv pair")
			}
			for _, value := range []string{"", "1"} {
				metadata := viper.New()
				if value != "" {
					metadata.Set("annotations."+SharedArgvAnnotation, value)
				}
				if ok, err := sharedArgvOf(metadata, m); err == nil || ok {
					t.Fatalf("sharedArgvOf annotation %q admitted a partial pair: %v %v", value, ok, err)
				}
			}
			sharedEnableTestStart(t)
			host := &sharedFakeNativeHost{manifest: m}
			if _, err := startSharedTestNode(withSharedTestStart(t.Context(), host.seams(nil)), sharedTestConfig()); err == nil {
				t.Fatal("node started from a partial argv pair")
			}
		})
	}
	// A wrong geometry of a present pair stays refused.
	bad := sharedProductManifest(p)
	m := bad.Maps[sharedArgvJudgedMap]
	m.ValueSize++
	bad.Maps[sharedArgvJudgedMap] = m
	if err := validateSharedProductControl(p, bad); err == nil {
		t.Fatal("control geometry admitted a wrong se_argv_judged")
	}
}

// TestSharedArgvNodeHealth: ArgvHealth reports the window since node start;
// UNKNOWN reasons and commit check results never make the node NotReady; a
// failed Strict kill does, stickily, as do a backwards or unreadable
// witness.
func TestSharedArgvNodeHealth(t *testing.T) {
	sharedEnableTestStart(t)
	start := func(t *testing.T) (*NodeEnforcer, *sharedFakeNativeHost) {
		host := &sharedFakeNativeHost{manifest: sharedProductFakeManifest()}
		// A kill failure before this node started is not this node's.
		host.argv[ArgvKillFailed] = 4
		q := host.seams(nil)
		q.newProductPublisher = func(operators.GadgetContext, *operators.NativeResources) (SharedRoutePublisher, error) {
			return newSharedFakePublisher(), nil
		}
		n, err := startSharedTestNode(withSharedTestStart(t.Context(), q), sharedTestConfig())
		if err != nil {
			t.Fatal(err)
		}
		return n, host
	}
	set := func(h *sharedFakeNativeHost, f func(*[ArgvStats]uint64, *error)) {
		h.exitMu.Lock()
		defer h.exitMu.Unlock()
		f(&h.argv, &h.argvErr)
	}

	t.Run("kill failure", func(t *testing.T) {
		n, host := start(t)
		set(host, func(c *[ArgvStats]uint64, _ *error) {
			c[ArgvRead], c[ArgvOverCount], c[ArgvArmed], c[ArgvChanged], c[ArgvKilled] = 7, 1, 5, 2, 2
		})
		got, err := n.ArgvHealth()
		if err != nil || got.Read != 7 || got.OverCount != 1 || got.Armed != 5 || got.Changed != 2 || got.Killed != 2 || got.KillFailed != 0 {
			t.Fatalf("ArgvHealth %+v, %v", got, err)
		}
		if err := sharedReadyAll(n, host.gc); err != nil {
			t.Fatalf("Ready with argv outcomes: %v", err)
		}
		set(host, func(c *[ArgvStats]uint64, _ *error) { c[ArgvKillFailed]++ })
		if err := n.Ready(host.gc); err == nil || !strings.Contains(err.Error(), "Strict kills failed") {
			t.Fatalf("kill failure Ready: %v", err)
		}
		if _, err := n.ArgvHealth(); err == nil {
			t.Fatal("the kill failure is not sticky")
		}
		_ = n.StopNode(t.Context())
	})

	t.Run("backwards witness", func(t *testing.T) {
		n, host := start(t)
		set(host, func(c *[ArgvStats]uint64, _ *error) { c[ArgvKillFailed] = 3 })
		if err := n.Ready(host.gc); err == nil || !strings.Contains(err.Error(), "backwards") {
			t.Fatalf("backwards Ready: %v", err)
		}
		_ = n.StopNode(t.Context())
	})

	t.Run("unreadable witness", func(t *testing.T) {
		n, host := start(t)
		set(host, func(_ *[ArgvStats]uint64, e *error) { *e = errors.New("lookup failed") })
		if err := n.Ready(host.gc); err == nil || !strings.Contains(err.Error(), "lookup failed") {
			t.Fatalf("unreadable Ready: %v", err)
		}
		_ = n.StopNode(t.Context())
	})
}

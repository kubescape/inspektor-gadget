// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

//go:build bindings_measure

package fullruntime

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

// TestBindingsLeakTickTiming times the leak tick of a product object built
// with BINDINGS_MEASURE_COUNT bindings (BINDINGS_MEASURE_OBJECT), as root on
// a disposable test machine. The leak check reads the object's own maps,
// created from its spec (nothing is loaded or attached); only the routes are
// fakes, every slot ACTIVE, so each tick visits every binding. It reports one
// tick with no check due and one due charge scan of every binding.
func TestBindingsLeakTickTiming(t *testing.T) {
	path := os.Getenv("BINDINGS_MEASURE_OBJECT")
	n, err := strconv.ParseUint(os.Getenv("BINDINGS_MEASURE_COUNT"), 10, 32)
	if path == "" || err != nil || n == 0 {
		t.Fatal("set BINDINGS_MEASURE_OBJECT and BINDINGS_MEASURE_COUNT")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	spec, err := ebpf.LoadCollectionSpec(path)
	if err != nil {
		t.Fatal(err)
	}
	real := func(name string) *ebpf.Map {
		ms := spec.Maps[name]
		if ms == nil {
			t.Fatalf("no map %s", name)
		}
		m, err := ebpf.NewMap(ms)
		if err != nil {
			t.Fatalf("map %s: %v", name, err)
		}
		t.Cleanup(func() { m.Close() })
		return m
	}
	const task, work = 128, 32
	c := &productCommander{profile: SharedProfile{
		Bindings: n, Tasks: n * task, Scratch: n * work,
		PerBinding: SharedQuota{Tasks: task, Scratch: work}, ExitTombstones: 4096 * n,
	}}
	c.classChange = true
	routes := sharedFakeMap{}
	for slot := uint32(0); uint64(slot) < n; slot++ {
		routes[slot] = sharedRouteBytes(1, 0xc0+uint64(slot), 0x100+uint64(slot), 1, sharedTestRouteActive)
	}
	c.routes = routes
	c.roots = real(sharedBindingRootsMap)
	c.taskAccounts = real(sharedTaskAccountsMap)
	c.workAccounts = real(sharedWorkAccountsMap)
	c.exitAccounts = real(sharedExitAccountsMap)
	// Without the overflow gauge every tick is due (its count is unknown).
	c.exitOverflow = real(sharedExitOverflowMap)
	var reads uint64
	c.taskCharges = &bindingsMeasureCounted{real(sharedTaskChargesMap), &reads}
	c.workCharges = &bindingsMeasureCounted{real(sharedWorkChargesMap), &reads}
	c.taskMeta = &bindingsMeasureCounted{real(sharedTaskMetaMap), &reads}

	const ticks = 200
	now := time.Unix(20_000_000, 0)
	start := time.Now()
	for range ticks {
		now = now.Add(sharedLeakPollInterval)
		c.runLeakChecks(context.Background(), now)
	}
	tick := time.Since(start) / ticks
	// tick_not_due must time ticks with no check due: no charge was read.
	if reads != 0 {
		t.Fatalf("%d charge reads in %d not-due ticks", reads, ticks)
	}

	start = time.Now()
	for range ticks {
		for slot := uint32(0); uint64(slot) < n; slot++ {
			scope := 0x100 + uint64(slot)
			if _, ok := c.pollTaskCharges(slot, scope); !ok {
				t.Fatalf("slot %d: TASK charges unreadable", slot)
			}
			if _, _, ok := c.pollUnnamedWork(slot, scope); !ok {
				t.Fatalf("slot %d: WORK charges unreadable", slot)
			}
		}
	}
	scan := time.Since(start) / ticks
	t.Logf("MEASURE bindings=%d tick_not_due=%v due_scan_all=%v due_scan_per_binding=%v", n, tick, scan, scan/time.Duration(n))
}

// bindingsMeasureCounted counts the charge and owner reads of the leak check.
type bindingsMeasureCounted struct {
	m     *ebpf.Map
	reads *uint64
}

func (b *bindingsMeasureCounted) LookupBytes(key interface{}) ([]byte, error) {
	*b.reads++
	return b.m.LookupBytes(key)
}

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

package ebpfoperator

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/stretchr/testify/require"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/logger"
)

// fakeLostSampleMap is a per-CPU lost sample map in memory, as the eBPF
// program's gadget_reserve_buf() would fill it: its counters only ever go up.
type fakeLostSampleMap struct {
	mu        sync.Mutex
	perCPU    []uint64
	lookupErr error
	lookups   int
	// afterLookup, if set, runs right after Lookup copied the values, as a
	// loss that lands on a CPU while the poller is still reading would.
	afterLookup func(perCPU []uint64)
}

func (f *fakeLostSampleMap) lose(cpu int, n uint64) {
	f.mu.Lock()
	f.perCPU[cpu] += n
	f.mu.Unlock()
}

func (f *fakeLostSampleMap) set(cpu int, v uint64) {
	f.mu.Lock()
	f.perCPU[cpu] = v
	f.mu.Unlock()
}

func (f *fakeLostSampleMap) setLookupErr(err error) {
	f.mu.Lock()
	f.lookupErr = err
	f.mu.Unlock()
}

func (f *fakeLostSampleMap) lookupCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lookups
}

func (f *fakeLostSampleMap) Lookup(key, valueOut any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups++
	if f.lookupErr != nil {
		return f.lookupErr
	}
	copy(valueOut.([]uint64), f.perCPU)
	if f.afterLookup != nil {
		f.afterLookup(f.perCPU)
	}
	return nil
}

type fakeRingbufReader struct{ sample []byte }

func (f *fakeRingbufReader) ReadInto(rec *ringbuf.Record) error {
	rec.RawSample = f.sample
	return nil
}

func newTestPoller(t *testing.T, m *fakeLostSampleMap) *lostSamplePoller {
	t.Helper()
	ds, err := datasource.New(datasource.TypeSingle, "lost_poller")
	require.NoError(t, err)
	p := &lostSamplePoller{
		m:       m,
		cpus:    len(m.perCPU),
		ds:      ds,
		logger:  logger.DefaultLogger(),
		lossLog: logger.DefaultLogger(),
		checker: datasource.RegisterLostDataChecker(),
	}
	// Unregister is idempotent; it also removes a checker a test left as a
	// tombstone, so the process-wide set is empty for the next test.
	t.Cleanup(p.checker.Unregister)
	return p
}

// startPoller runs p.run on a goroutine with a test tick channel. stop closes
// done and waits for run to return.
func startPoller(p *lostSamplePoller) (ticks chan time.Time, stop func()) {
	ticks = make(chan time.Time)
	done := make(chan struct{})
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		p.run(ticks, done)
	}()
	var once sync.Once
	return ticks, func() {
		once.Do(func() {
			close(done)
			<-returned
		})
	}
}

// TestLostSamplePollerReportsLossWhenPolled drives lostSamplePoller.run, the
// loop the ring buffer tracer runs, with a fake map and a test tick channel.
// The tests in this file are not parallel: LostDataTotal and
// LostDataCheckedAt are process-wide.
func TestLostSamplePollerReportsLossWhenPolled(t *testing.T) {
	m := &fakeLostSampleMap{perCPU: make([]uint64, 4)}
	p := newTestPoller(t, m)
	require.True(t, datasource.LostDataCheckedAt().IsZero(), "before its first poll the tracer holds the checked time at zero")

	start := time.Now()
	ticks, stop := startPoller(p)
	defer stop()

	// run polls once at start, before any tick.
	require.Eventually(t, func() bool { return m.lookupCount() == 1 }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return !datasource.LostDataCheckedAt().Before(start) }, time.Second, time.Millisecond)

	total := datasource.LostDataTotal()
	m.lose(0, 3)
	m.lose(2, 4)
	lossAt := time.Now()

	ticks <- time.Now()
	require.Eventually(t, func() bool { return m.lookupCount() == 2 }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return !datasource.LostDataCheckedAt().Before(lossAt) }, time.Second, time.Millisecond,
		"the poll after the loss advances the checked time past it")
	require.Equal(t, total+7, datasource.LostDataTotal(),
		"the loss is in the total once polled, with no ring buffer read")

	// The ring buffer read path reports no loss of its own, so the samples
	// counted by the poller are not counted again.
	readCb := newRingbufReadCb(&fakeRingbufReader{sample: []byte{1}})
	sample, lost, err := readCb()
	require.NoError(t, err)
	require.Equal(t, []byte{1}, sample)
	require.Zero(t, lost)

	// The map is not reset, but a poll with no new loss adds nothing: only
	// the increase since the previous read is reported.
	tickAt := time.Now()
	ticks <- tickAt
	require.Eventually(t, func() bool { return !datasource.LostDataCheckedAt().Before(tickAt) }, time.Second, time.Millisecond)
	require.Equal(t, 3, m.lookupCount())
	require.Equal(t, total+7, datasource.LostDataTotal())

	// A failed read keeps the previous checked time, and the loss is
	// reported by the next successful read.
	checked := datasource.LostDataCheckedAt()
	m.lose(1, 2)
	m.setLookupErr(errors.New("lookup failed"))
	ticks <- time.Now()
	require.Eventually(t, func() bool { return m.lookupCount() == 4 }, time.Second, time.Millisecond)
	require.Equal(t, checked, datasource.LostDataCheckedAt())
	require.Equal(t, total+7, datasource.LostDataTotal())

	m.setLookupErr(nil)
	ticks <- time.Now()
	require.Eventually(t, func() bool { return datasource.LostDataTotal() == total+9 }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return datasource.LostDataCheckedAt().After(checked) }, time.Second, time.Millisecond)
}

// TestLostSamplePollerCountsLossDuringRead is the case a read-then-reset
// poller got wrong: a loss that lands on a CPU right after the map was read
// would have been erased by the reset. The poller does not reset the map, so
// that loss is in the next read, and each increment is counted exactly once.
func TestLostSamplePollerCountsLossDuringRead(t *testing.T) {
	m := &fakeLostSampleMap{perCPU: make([]uint64, 4)}
	var injected uint64
	m.afterLookup = func(perCPU []uint64) {
		// Every read is followed at once by a loss on two CPUs.
		perCPU[1] += 5
		perCPU[3]++
		injected += 6
	}
	p := newTestPoller(t, m)
	total := datasource.LostDataTotal()

	for range 10 {
		m.lose(0, 2)
		injected += 2
		require.NoError(t, p.poll())
	}
	// One last read without an injection, as the final poll on stop.
	m.afterLookup = nil
	require.NoError(t, p.poll())

	require.Equal(t, uint64(80), injected)
	require.Equal(t, total+injected, datasource.LostDataTotal(),
		"every increment, including those right after a read, is counted exactly once")
}

// TestLostSamplePollerCountsResetValue: a counter below its previous value can
// only have been reset (or wrapped); its whole value is counted as new.
func TestLostSamplePollerCountsResetValue(t *testing.T) {
	m := &fakeLostSampleMap{perCPU: make([]uint64, 2)}
	p := newTestPoller(t, m)
	total := datasource.LostDataTotal()

	m.set(0, 10)
	m.set(1, 4)
	require.NoError(t, p.poll())
	require.Equal(t, total+14, datasource.LostDataTotal())

	m.set(0, 3) // reset, then 3 new losses
	m.set(1, 6) // 2 new losses
	require.NoError(t, p.poll())
	require.Equal(t, total+19, datasource.LostDataTotal())
}

// TestLostSamplePollerShutdownOrdering: when the tracer is closed, its eBPF
// programs can still be attached, so a loss can land after the poll on done.
// The checker stays registered, frozen at that poll, until finish runs after
// the programs are detached; finish counts the late loss, then unregisters.
func TestLostSamplePollerShutdownOrdering(t *testing.T) {
	m := &fakeLostSampleMap{perCPU: make([]uint64, 2)}
	p := newTestPoller(t, m)
	released := false
	p.release = func() { released = true }
	_, stop := startPoller(p)
	require.Eventually(t, func() bool { return m.lookupCount() == 1 }, time.Second, time.Millisecond)

	total := datasource.LostDataTotal()
	m.lose(1, 5)
	stop()
	require.Equal(t, 2, m.lookupCount(), "done triggers one more poll")
	require.Equal(t, total+5, datasource.LostDataTotal(), "that poll counts the loss after the last tick")
	frozen := datasource.LostDataCheckedAt()
	require.False(t, frozen.IsZero())

	// A producer that is still attached loses a sample after that poll.
	m.lose(0, 3)
	lateLossAt := time.Now()
	time.Sleep(5 * time.Millisecond)
	require.Equal(t, frozen, datasource.LostDataCheckedAt(),
		"the stopped tracer keeps the checked time frozen while its producers may still be attached")
	require.True(t, datasource.LostDataCheckedAt().Before(lateLossAt),
		"so the checked time never passes the uncounted loss")

	// The programs are detached: finish reads the map a last time.
	p.finish()
	require.Equal(t, total+8, datasource.LostDataTotal(), "the last poll counts the loss that landed after the poll on done")
	require.True(t, released, "finish releases the poller's map handle")
	require.False(t, datasource.LostDataCheckedAt().Before(lateLossAt),
		"after a successful last poll the checker is unregistered")
}

// TestLostSamplePollerFailedFinishLeavesTombstone: if the last poll fails,
// the checker stays registered, frozen at the last successful poll, so
// LostDataCheckedAt never claims completeness past it.
func TestLostSamplePollerFailedFinishLeavesTombstone(t *testing.T) {
	m := &fakeLostSampleMap{perCPU: make([]uint64, 2)}
	p := newTestPoller(t, m)
	_, stop := startPoller(p)
	require.Eventually(t, func() bool { return !datasource.LostDataCheckedAt().IsZero() }, time.Second, time.Millisecond)
	stop()
	lastOK := datasource.LostDataCheckedAt()

	m.setLookupErr(errors.New("lookup failed"))
	p.finish()

	time.Sleep(5 * time.Millisecond)
	require.Equal(t, lastOK, datasource.LostDataCheckedAt(),
		"the tombstone holds the checked time at the last successful poll")
}

// TestLostSamplePollerNeverPolledLeavesZeroTombstone: a tracer that never
// completed a poll holds LostDataCheckedAt at the zero time after it stops.
func TestLostSamplePollerNeverPolledLeavesZeroTombstone(t *testing.T) {
	m := &fakeLostSampleMap{perCPU: make([]uint64, 2), lookupErr: errors.New("lookup failed")}
	p := newTestPoller(t, m)
	_, stop := startPoller(p)
	require.Eventually(t, func() bool { return m.lookupCount() == 1 }, time.Second, time.Millisecond)

	stop()
	p.finish()
	require.True(t, datasource.LostDataCheckedAt().IsZero())
}

// TestCloseFinishesLostSamplePollers: ebpfInstance.Stop leaves the checker
// frozen; only Close, after every program is detached, polls a last time and
// unregisters it.
func TestCloseFinishesLostSamplePollers(t *testing.T) {
	m := &fakeLostSampleMap{perCPU: make([]uint64, 2)}
	p := newTestPoller(t, m)
	i := &ebpfInstance{done: make(chan struct{}), bpfOperator: &ebpfOperator{}, lostPollers: []*lostSamplePoller{p}}
	require.NoError(t, p.poll())

	require.NoError(t, i.Stop(nil))
	total := datasource.LostDataTotal()
	m.lose(1, 4) // a producer still attached after Stop
	lateLossAt := time.Now()
	require.True(t, datasource.LostDataCheckedAt().Before(lateLossAt), "Stop does not end coverage")

	require.NoError(t, i.Close(nil))
	require.Equal(t, total+4, datasource.LostDataTotal(), "Close's last poll counts the loss after Stop")
	require.False(t, datasource.LostDataCheckedAt().Before(lateLossAt), "and unregisters the checker")
	require.Nil(t, i.lostPollers)
}

// TestRegisterLostDataChecker covers the checker runTracer registers before
// it starts the reader goroutine.
func TestRegisterLostDataChecker(t *testing.T) {
	before := time.Now()
	require.False(t, datasource.LostDataCheckedAt().Before(before), "no checker registered")

	t.Run("perf buffer tracer holds the checked time at zero", func(t *testing.T) {
		tr := &Tracer{mapType: ebpf.PerfEventArray}
		tr.registerLostDataChecker()
		require.NotNil(t, tr.lostChecker)
		defer tr.lostChecker.Unregister()
		require.True(t, datasource.LostDataCheckedAt().IsZero(),
			"perf buffer loss is outside the watermark: zero while the tracer runs")
	})

	t.Run("ring buffer tracer with a lost sample map is visible before its first poll", func(t *testing.T) {
		tr := &Tracer{mapType: ebpf.RingBuf, lostSampleMap: new(ebpf.Map)}
		tr.registerLostDataChecker()
		require.NotNil(t, tr.lostChecker)
		defer tr.lostChecker.Unregister()
		require.True(t, datasource.LostDataCheckedAt().IsZero())
	})

	t.Run("ring buffer tracer without a lost sample map registers nothing", func(t *testing.T) {
		tr := &Tracer{mapType: ebpf.RingBuf}
		tr.registerLostDataChecker()
		require.Nil(t, tr.lostChecker)
		require.False(t, datasource.LostDataCheckedAt().IsZero())
	})
}

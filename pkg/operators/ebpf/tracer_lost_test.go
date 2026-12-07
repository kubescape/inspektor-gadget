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
// program's gadget_reserve_buf() would fill it.
type fakeLostSampleMap struct {
	mu        sync.Mutex
	perCPU    []uint64
	lookupErr error
	lookups   int
}

func (f *fakeLostSampleMap) lose(cpu int, n uint64) {
	f.mu.Lock()
	f.perCPU[cpu] += n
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
	return nil
}

func (f *fakeLostSampleMap) Update(key, value any, flags ebpf.MapUpdateFlags) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	copy(f.perCPU, value.([]uint64))
	return nil
}

type fakeRingbufReader struct{ sample []byte }

func (f *fakeRingbufReader) ReadInto(rec *ringbuf.Record) error {
	rec.RawSample = f.sample
	return nil
}

// TestLostSamplePollerReportsLossWhenPolled drives lostSamplePoller.run, the
// loop the ring buffer tracer runs, with a fake map and a test tick channel.
// It is not parallel: LostDataTotal and LostDataCheckedAt are process-wide.
func TestLostSamplePollerReportsLossWhenPolled(t *testing.T) {
	ds, err := datasource.New(datasource.TypeSingle, "lost_poller")
	require.NoError(t, err)

	m := &fakeLostSampleMap{perCPU: make([]uint64, 4)}
	p := &lostSamplePoller{
		m:       m,
		cpus:    4,
		ds:      ds,
		logger:  logger.DefaultLogger(),
		lossLog: logger.DefaultLogger(),
		checker: datasource.RegisterLostDataChecker(),
	}
	defer p.checker.Unregister()
	require.True(t, datasource.LostDataCheckedAt().IsZero(), "before its first poll the tracer holds the checked time at zero")

	ticks := make(chan time.Time)
	done := make(chan struct{})
	runDone := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(runDone)
		p.run(ticks, done)
	}()
	defer func() {
		close(done)
		<-runDone
	}()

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

	// The map was reset: a poll with no new loss adds nothing.
	tickAt := time.Now()
	ticks <- tickAt
	require.Eventually(t, func() bool { return !datasource.LostDataCheckedAt().Before(tickAt) }, time.Second, time.Millisecond)
	require.Equal(t, 3, m.lookupCount())
	require.Equal(t, total+7, datasource.LostDataTotal())

	// A failed read keeps the previous checked time, and the loss stays in
	// the map for the next poll.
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

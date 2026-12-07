// Copyright 2024-2025 The Inspektor Gadget authors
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
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadgets"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/logger"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
)

type Tracer struct {
	mapName    string
	structName string

	ds              datasource.DataSource
	accessor        datasource.FieldAccessor
	restAccessor    datasource.FieldAccessor
	restLenAccessor datasource.FieldAccessor

	mapType       ebpf.MapType
	eventSize     uint32 // needed to trim trailing bytes when reading for perf event array
	lostSampleMap *ebpf.Map
	// lostChecker is registered by runTracer before receiveEvents starts, so
	// datasource.LostDataCheckedAt never misses a running tracer. See
	// registerLostDataChecker.
	lostChecker *datasource.LostDataChecker
	// lostPoller reads lostSampleMap; nil without a lost sample map.
	lostPoller    *lostSamplePoller
	ringbufReader *ringbuf.Reader
	perfReader    *perf.Reader
	slowBuf       []byte
	logger        logger.Logger
	done          chan struct{}
	closeOnce     sync.Once
}

func validateTracerMap(traceMap *ebpf.MapSpec) error {
	if traceMap.Type != ebpf.RingBuf && traceMap.Type != ebpf.PerfEventArray {
		return fmt.Errorf("map %q has a wrong type, expected: ringbuf or perf event array, got: %s",
			traceMap.Name, traceMap.Type.String())
	}
	return nil
}

// fixTracerMap updates the tracer map type in case ringbuf is not available.
func (i *ebpfInstance) fixTracerMap(t btf.Type, varName string) error {
	bufMap, ok := i.collectionSpec.Maps[varName]
	if !ok {
		return fmt.Errorf("map %q not found in eBPF object", varName)
	}

	if !isRingbufAvailable() {
		bufMap.Type = ebpf.PerfEventArray
		bufMap.KeySize = 4
		bufMap.ValueSize = 4
	}

	return nil
}

func (i *ebpfInstance) populateTracer(t btf.Type, varName string) error {
	i.logger.Debugf("populating tracer %q", varName)

	parts := strings.Split(varName, typeSplitter)
	if len(parts) != 3 {
		return fmt.Errorf("invalid tracer info: %q", varName)
	}

	name := parts[0]
	mapName := parts[1]
	structName := parts[2]

	i.logger.Debugf("> name       : %q", name)
	i.logger.Debugf("> map name   : %q", mapName)
	i.logger.Debugf("> struct name: %q", structName)

	tracerMap, ok := i.collectionSpec.Maps[mapName]
	if !ok {
		return fmt.Errorf("map %q not found in eBPF object", mapName)
	}

	if err := validateTracerMap(tracerMap); err != nil {
		return fmt.Errorf("trace map is invalid: %w", err)
	}

	var btfStruct *btf.Struct
	if err := i.collectionSpec.Types.TypeByName(structName, &btfStruct); err != nil {
		return fmt.Errorf("finding struct %q in eBPF object: %w", structName, err)
	}

	i.logger.Debugf("adding tracer %q", name)
	i.tracers[name] = &Tracer{
		mapName:    mapName,
		structName: btfStruct.Name,
		eventSize:  btfStruct.Size,
		done:       make(chan struct{}),
	}

	err := i.populateStructDirect(btfStruct)
	if err != nil {
		return fmt.Errorf("populating struct %q for tracer %q: %w", btfStruct.Name, name, err)
	}

	return nil
}

// lostSampleMap is the part of *ebpf.Map that lostSamplePoller uses.
type lostSampleMap interface {
	Lookup(key, valueOut any) error
}

// lostSamplePoller reads the lost sample map of a ring buffer tracer.
//
// A ring buffer does not report lost samples itself. gadget_reserve_buf() and
// gadget_output_buf() count them, per CPU, in a map declared for each ring
// buffer; the eBPF side only ever increments those counters. The poller never
// writes the map: it keeps the per-CPU values of its previous read and reports
// the increase since then to the data source at once, without waiting for the
// next ring buffer record. A loss that lands while the map is being read is in
// the next read, so every increment is reported exactly once. Then the poller
// sets its checker's checked time to the time taken just before the read, so
// that datasource.LostDataCheckedAt can tell up to when the count is complete.
type lostSamplePoller struct {
	m       lostSampleMap
	cpus    int
	ds      datasource.DataSource
	logger  logger.Logger
	lossLog logger.Logger
	checker *datasource.LostDataChecker
	// release, if set, closes the poller's own handle on the map (see
	// newLostSamplePoller); finish calls it.
	release func()
	// prev holds the per-CPU values of the last successful read; nil before
	// the first one, which is the same as all zero (the map starts at zero).
	prev []uint64
}

// poll reads the lost sample map once and reports the sum of the per-CPU
// increases since the previous successful read. A value below its previous one
// can only mean the counter was reset or wrapped; its whole value is then
// counted as new. If the read fails, poll reports nothing, keeps the previous
// values and checked time, and returns the error; the loss is reported by the
// next successful read.
func (p *lostSamplePoller) poll() error {
	cur := make([]uint64, p.cpus)
	zero := uint32(0)

	checkedAt := time.Now()
	if err := p.m.Lookup(&zero, cur); err != nil {
		p.logger.Warnf("getting lost samples: %v", err)
		return err
	}

	sum := uint64(0)
	for i, v := range cur {
		prev := uint64(0)
		if i < len(p.prev) {
			prev = p.prev[i]
		}
		if v >= prev {
			sum += v - prev
		} else {
			sum += v
		}
	}
	p.prev = cur
	if sum > 0 {
		p.lossLog.Warnf("reading event: lost %d samples", sum)
		p.ds.ReportLostData(sum)
	}
	p.checker.SetCheckedAt(checkedAt)
	return nil
}

// run polls once at once, then on every tick until done is closed, then polls
// once more. It does not unregister the checker: when done is closed the
// eBPF programs that write the map can still be attached, so a loss can still
// land after this poll. The checker stays registered, frozen at this poll,
// until finish runs after the programs are detached.
func (p *lostSamplePoller) run(ticks <-chan time.Time, done <-chan struct{}) {
	p.poll()
	for {
		select {
		case <-done:
			p.poll()
			return
		case <-ticks:
		}
		p.poll()
	}
}

// finish ends the poller's coverage. The eBPF operator calls it from
// ebpfInstance.Close once every program of the instance is detached, so no
// loss can land in the map any more, and after run returned. It polls a last
// time: if that succeeds, every loss of the tracer has been reported and the
// checker is unregistered. Otherwise the checker stays registered for the life
// of the process, frozen at its last successful poll (or the zero time), so
// that datasource.LostDataCheckedAt never claims completeness past it. finish
// then releases the poller's map.
func (p *lostSamplePoller) finish() {
	if err := p.poll(); err == nil {
		p.checker.Unregister()
	} else {
		p.logger.Warnf("final read of lost samples failed: lost data is reported as checked only up to the last successful read for the rest of the process")
	}
	if p.release != nil {
		p.release()
	}
}

// ringbufRecordReader is the part of *ringbuf.Reader that newRingbufReadCb uses.
type ringbufRecordReader interface {
	ReadInto(*ringbuf.Record) error
}

// newRingbufReadCb returns the read callback of a ring buffer tracer. It always
// returns 0 lost samples: ring buffer losses are reported by lostSamplePoller.
func newRingbufReadCb(r ringbufRecordReader) func() ([]byte, uint64, error) {
	var rec ringbuf.Record
	return func() ([]byte, uint64, error) {
		err := r.ReadInto(&rec)
		return rec.RawSample, 0, err
	}
}

func (t *Tracer) receiveEvents(gadgetCtx operators.GadgetContext, wg *sync.WaitGroup) error {
	defer wg.Done()

	var readCb func() (data []byte, lost uint64, err error)

	switch t.mapType {
	case ebpf.RingBuf:
		if p := t.lostPoller; p != nil {
			lostSamplesDone := make(chan struct{})
			go func() {
				defer close(lostSamplesDone)
				ticker := time.NewTicker(time.Second)
				defer ticker.Stop()
				p.run(ticker.C, t.done)
			}()
			defer func() { <-lostSamplesDone }()
		}

		readCb = newRingbufReadCb(t.ringbufReader)
	case ebpf.PerfEventArray:
		var rec perf.Record
		readCb = func() ([]byte, uint64, error) {
			err := t.perfReader.ReadInto(&rec)
			return rec.RawSample, rec.LostSamples, err
		}
	default:
		return fmt.Errorf("invalid map type")
	}

	t.slowBuf = make([]byte, t.eventSize)
	for {
		sample, lost, err := readCb()
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return err
			}
			gadgetCtx.Logger().Warnf("error reading event: %v", err)
			continue
		}

		if lost > 0 {
			gadgetCtx.Logger().Warnf("reading event: lost %d samples", lost)
			t.ds.ReportLostData(lost)
			continue
		}

		if err := t.processEvent(gadgetCtx, sample); err != nil {
			gadgetCtx.Logger().Warnf("error processing event: %v", err)
			continue
		}
	}
}

func (t *Tracer) processEvent(gadgetCtx operators.GadgetContext, fullSample []byte) error {
	pSingle, err := t.ds.NewPacketSingle()
	if err != nil {
		return fmt.Errorf("creating new packet: %w", err)
	}

	sample := fullSample
	sampleLen := uint32(len(fullSample))
	if sampleLen < t.eventSize {
		// event is truncated; we need to copy
		copy(t.slowBuf, fullSample)

		// zero difference; TODO: improve
		for i := len(fullSample); i < int(t.eventSize); i++ {
			t.slowBuf[i] = 0
		}
		sample = t.slowBuf
	} else if sampleLen > t.eventSize {
		// event has trailing garbage, remove it
		sample = sample[:t.eventSize]
	}

	if err := t.accessor.Set(pSingle, sample); err != nil {
		t.ds.Release(pSingle)
		return fmt.Errorf("setting buffer: %w", err)
	}

	if t.restAccessor != nil && sampleLen > t.eventSize {
		xlen := sampleLen - t.eventSize

		if t.restLenAccessor != nil {
			// Read length
			xlen, err = t.restLenAccessor.Uint32(pSingle)
			if err != nil {
				return fmt.Errorf("getting rest length: %w", err)
			}

			if t.eventSize+xlen > sampleLen {
				return fmt.Errorf("rest length %d is larger than data length %d - event size %d",
					xlen, sampleLen, t.eventSize)
			}
		}

		t.restAccessor.Set(pSingle, fullSample[t.eventSize:t.eventSize+xlen])
	}

	if err := t.ds.EmitAndRelease(pSingle); err != nil {
		return fmt.Errorf("emitting data: %w", err)
	}

	return nil
}

func (t *Tracer) close() {
	t.closeOnce.Do(func() {
		if t.done != nil {
			close(t.done)
		}
		if t.ringbufReader != nil {
			t.ringbufReader.Close()
		}
		if t.perfReader != nil {
			t.perfReader.Close()
		}
	})
}

// registerLostDataChecker registers the tracer's datasource.LostDataChecker,
// before its reader goroutine starts. Until the tracer's first poll the checker
// holds datasource.LostDataCheckedAt at the zero time.
//
//   - A ring buffer tracer with a lost sample map polls that map and advances
//     its checker (see lostSamplePoller). It unregisters only after a
//     successful poll once the instance's programs are detached
//     (ebpfInstance.Close calls lostSamplePoller.finish); until then, and for
//     the process's life if that poll fails or Close never runs, the checker
//     stays frozen at its last poll.
//   - A perf buffer tracer's checker never advances and is never unregistered.
//     Perf buffer losses are only known when the reader reaches the records
//     that carry them, and records still unread when the tracer stops are
//     never counted, so no time can be claimed as complete for them: while a
//     perf buffer tracer runs, and after it ran, LostDataCheckedAt is the zero
//     time.
//   - A ring buffer tracer without a lost sample map registers nothing: it has
//     no way to see its losses at all.
func (t *Tracer) registerLostDataChecker() {
	switch {
	case t.mapType == ebpf.RingBuf && t.lostSampleMap != nil,
		t.mapType == ebpf.PerfEventArray:
		t.lostChecker = datasource.RegisterLostDataChecker()
	}
}

// newLostSamplePoller returns the poller of a ring buffer tracer's lost sample
// map. The poller reads the map through its own handle (a clone of the map's
// file descriptor), so that ebpfInstance.Close can poll it a last time after
// the collection, and the programs that write the map, are closed.
func newLostSamplePoller(gadgetCtx operators.GadgetContext, t *Tracer) (*lostSamplePoller, error) {
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("getting eBPF possible CPUs: %w", err)
	}
	m, err := t.lostSampleMap.Clone()
	if err != nil {
		return nil, fmt.Errorf("cloning the map: %w", err)
	}
	return &lostSamplePoller{
		m:       m,
		cpus:    cpus,
		ds:      t.ds,
		logger:  t.logger,
		lossLog: gadgetCtx.Logger(),
		checker: t.lostChecker,
		release: func() { m.Close() },
	}, nil
}

// finishLostSamplePollers polls each ring buffer tracer's lost sample map a
// last time and ends its coverage (see lostSamplePoller.finish). Close calls
// it once every program of the instance is detached and every reader has
// stopped.
func (i *ebpfInstance) finishLostSamplePollers() {
	for _, p := range i.lostPollers {
		p.finish()
	}
	i.lostPollers = nil
}

func (i *ebpfInstance) runTracer(gadgetCtx operators.GadgetContext, tracer *Tracer) error {
	if tracer.mapName == "" {
		return fmt.Errorf("tracer map name empty")
	}

	m, ok := i.collection.Maps[tracer.mapName]
	if !ok {
		return fmt.Errorf("looking up tracer map %q: not found", tracer.mapName)
	}

	tracer.mapType = m.Type()

	var err error
	switch m.Type() {
	case ebpf.RingBuf:
		i.logger.Debugf("creating ringbuf reader for map %q", tracer.mapName)
		tracer.ringbufReader, err = ringbuf.NewReader(m)

		lostSamplesMapName := tracer.mapName + "_lost_samples"
		lostSamplesMap, ok := i.collection.Maps[lostSamplesMapName]
		if !ok {
			i.logger.Warnf("looking up lost sample map %q: not found; ring buffer lost samples will not be reported.", lostSamplesMapName)
		}
		tracer.lostSampleMap = lostSamplesMap
		tracer.logger = i.logger
	case ebpf.PerfEventArray:
		i.logger.Debugf("creating perf reader for map %q", tracer.mapName)
		tracer.perfReader, err = perf.NewReader(m, gadgets.PerfBufferPages*os.Getpagesize())
	default:
		return fmt.Errorf("unknown type for tracer map %q", tracer.mapName)
	}
	if err != nil {
		return fmt.Errorf("creating BPF map reader: %w", err)
	}

	// TODO: freezing ringbuf doesn't work: "device or resource busy"
	if m.Type() == ebpf.PerfEventArray {
		if err := gadgets.FreezeMaps(m); err != nil {
			return err
		}
	}

	tracer.registerLostDataChecker()
	if tracer.mapType == ebpf.RingBuf && tracer.lostChecker != nil {
		p, err := newLostSamplePoller(gadgetCtx, tracer)
		if err != nil {
			// The checker stays registered at the zero time: this tracer's
			// losses cannot be read, so no time is complete for them.
			i.logger.Warnf("reading lost samples of map %q: %v; lost data is reported as checked up to no time for the rest of the process", tracer.mapName, err)
		} else {
			tracer.lostPoller = p
			i.lostPollers = append(i.lostPollers, p)
		}
	}

	i.wg.Add(1)
	go tracer.receiveEvents(gadgetCtx, &i.wg)

	return nil
}

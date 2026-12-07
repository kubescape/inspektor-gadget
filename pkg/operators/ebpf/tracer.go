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
	Update(key, value any, flags ebpf.MapUpdateFlags) error
}

// lostSamplePoller reads the lost sample map of a ring buffer tracer.
//
// A ring buffer does not report lost samples itself. gadget_reserve_buf()
// counts them, per CPU, in a map declared for each ring buffer. The poller
// reads and resets that map, and reports the sum to the data source at once,
// without waiting for the next ring buffer record. Then it sets its checker's
// checked time to the time taken just before the read, so that
// datasource.LostDataCheckedAt can tell up to when the count is complete.
type lostSamplePoller struct {
	m       lostSampleMap
	cpus    int
	ds      datasource.DataSource
	logger  logger.Logger
	lossLog logger.Logger
	checker *datasource.LostDataChecker
}

// poll reads and resets the lost sample map once. If the read or the reset
// fails, it reports nothing and keeps the previous checked time; samples
// still in the map are reported by a later poll.
func (p *lostSamplePoller) poll() {
	readValues := make([]uint64, p.cpus)
	zeroValues := make([]uint64, p.cpus)
	zero := uint32(0)

	checkedAt := time.Now()
	if err := p.m.Lookup(&zero, readValues); err != nil {
		p.logger.Warnf("getting lost samples: %v", err)
		return
	}
	if err := p.m.Update(&zero, zeroValues, ebpf.UpdateExist); err != nil {
		p.logger.Warnf("resetting lost samples: %v", err)
		return
	}

	sum := uint64(0)
	for i := range readValues {
		sum += readValues[i]
	}
	if sum > 0 {
		p.lossLog.Warnf("reading event: lost %d samples", sum)
		p.ds.ReportLostData(sum)
	}
	p.checker.SetCheckedAt(checkedAt)
}

// run polls once at once, then on every tick until done is closed.
func (p *lostSamplePoller) run(ticks <-chan time.Time, done <-chan struct{}) {
	p.poll()
	for {
		select {
		case <-done:
			return
		case <-ticks:
		}
		p.poll()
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

	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return fmt.Errorf("getting eBPF possibles CPUs: %w", err)
	}

	switch t.mapType {
	case ebpf.RingBuf:
		if t.lostSampleMap != nil {
			p := &lostSamplePoller{
				m:       t.lostSampleMap,
				cpus:    cpus,
				ds:      t.ds,
				logger:  t.logger,
				lossLog: gadgetCtx.Logger(),
				checker: datasource.RegisterLostDataChecker(),
			}
			lostSamplesDone := make(chan struct{})
			go func() {
				defer close(lostSamplesDone)
				defer p.checker.Unregister()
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

	i.wg.Add(1)
	go tracer.receiveEvents(gadgetCtx, &i.wg)

	return nil
}

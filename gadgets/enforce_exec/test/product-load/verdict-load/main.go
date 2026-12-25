// Copyright 2026 The Inspektor Gadget authors
// SPDX-License-Identifier: Apache-2.0

// Command verdict-load is a test-only load gate for default-off enforce_exec
// candidate objects on a disposable test machine (any amd64 or arm64 kernel). It loads (never
// attaches) the collection and reports per-program verifier statistics. It
// never runs a program and never pins a map.
//
// Exit status: 0 when every program loaded, exitVerifierReject (3, with a
// VERIFIER-REJECT line on stdout) when the kernel verifier rejected the
// object (*ebpf.VerifierError: a program, or the object's BTF),
// exitTargetMissing (4, with a TARGET-MISSING line per program) when the
// kernel's BTF has no attach target of a program, and 1 for any other
// failure, such as an unreadable object or a failed memlock or map setup,
// where the kernel judged nothing.
//
// The attach targets are checked before the load, in program name order:
// the loader loads the programs in map order, so on a kernel that both lacks
// a target and rejects another program, the first error of the load would
// change from run to run.
package main

import (
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

func kernelCheck() (string, error) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return "", fmt.Errorf("amd64 or arm64 only")
	}
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "", err
	}
	release := unix.ByteSliceToString(u.Release[:])
	data, err := os.ReadFile("/sys/kernel/btf/vmlinux")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s btf %x", release, sha256.Sum256(data)), nil
}

func tail(s string, lines int) string {
	parts := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(parts) > lines {
		parts = parts[len(parts)-lines:]
	}
	return strings.Join(parts, "\n")
}

func run() error {
	object := flag.String("object", "", "explicit object path")
	live := flag.Bool("run-isolated", false, "load on a disposable test machine; default inspects only")
	pidMaxMaps := flag.String("pid-max-maps", "", "comma-separated ARRAY maps sized to /proc/sys/kernel/pid_max")
	each := flag.Bool("each", false, "load every program in isolation (single-program attribution)")
	match := flag.String("match", "", "with -each, only programs whose name contains this substring")
	verbose := flag.Int("verbose", 0, "with -each, print this many verifier log tail lines on failure")
	full := flag.Bool("full-log", false, "with -each, request the instruction-level verifier log")
	flag.Parse()
	if *object == "" {
		return fmt.Errorf("-object required")
	}
	spec, err := ebpf.LoadCollectionSpec(*object)
	if err != nil {
		return err
	}
	names := make([]string, 0, len(spec.Programs))
	for name, p := range spec.Programs {
		names = append(names, name)
		fmt.Printf("spec program %s type=%s attach=%s target=%s\n", name, p.Type, p.AttachType, p.AttachTo)
	}
	sort.Strings(names)
	for name, m := range spec.Maps {
		if m.Pinning != ebpf.PinNone {
			return fmt.Errorf("map %s requests pinning", name)
		}
	}
	fmt.Printf("spec: %d programs, %d maps\n", len(spec.Programs), len(spec.Maps))
	if !*live {
		return nil
	}
	release, err := kernelCheck()
	if err != nil {
		return err
	}
	fmt.Printf("kernel %s\n", release)
	if *pidMaxMaps != "" {
		raw, err := os.ReadFile("/proc/sys/kernel/pid_max")
		if err != nil {
			return err
		}
		pidMax, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 32)
		if err != nil {
			return err
		}
		for _, name := range strings.Split(*pidMaxMaps, ",") {
			m := spec.Maps[name]
			if m == nil || m.Type != ebpf.Array {
				return fmt.Errorf("pid_max map %s missing or not ARRAY", name)
			}
			m.MaxEntries = uint32(pidMax)
		}
	}
	if err = rlimit.RemoveMemlock(); err != nil {
		return err
	}
	if !*each {
		cache := btf.NewCache()
		kernel, err := cache.Kernel()
		if err != nil {
			return err
		}
		modules := func() ([]*btf.Spec, error) {
			list, err := cache.Modules()
			if err != nil {
				return nil, err
			}
			var out []*btf.Spec
			for _, m := range list {
				s, err := cache.Module(m)
				if err != nil {
					return nil, fmt.Errorf("module %s: %w", m, err)
				}
				out = append(out, s)
			}
			return out, nil
		}
		missing, err := missingTargets(spec, names, kernel, modules)
		if err != nil {
			// Not decided here: the loader reports what it finds.
			fmt.Fprintf(os.Stderr, "attach target preflight skipped: %v\n", err)
		}
		if len(missing) > 0 {
			for _, m := range missing {
				fmt.Println("TARGET-MISSING " + m)
			}
			return errTargetMissing
		}
	}
	if *each {
		failed := 0
		for _, name := range names {
			if *match != "" && !strings.Contains(name, *match) {
				continue
			}
			one := spec.Copy()
			for other := range one.Programs {
				if other != name {
					delete(one.Programs, other)
				}
			}
			opts := ebpf.ProgramOptions{LogSizeStart: 1 << 20}
			if *full {
				opts = ebpf.ProgramOptions{LogLevel: ebpf.LogLevelInstruction, LogSizeStart: 1 << 30}
			}
			c, err := ebpf.NewCollectionWithOptions(one, ebpf.CollectionOptions{Programs: opts})
			if err != nil {
				failed++
				msg := err.Error()
				if i := strings.Index(msg, "\n"); i > 0 {
					msg = msg[:i]
				}
				if len(msg) > 300 {
					msg = msg[:300]
				}
				fmt.Printf("FAIL %-52s %s\n", name, msg)
				var ve *ebpf.VerifierError
				if *verbose > 0 && errors.As(err, &ve) {
					fmt.Println(tail(fmt.Sprintf("%+v", ve), *verbose))
				}
				continue
			}
			insns := uint32(0)
			if info, err := c.Programs[name].Info(); err == nil {
				insns, _ = info.VerifiedInstructions()
			}
			fmt.Printf("ok   %-52s verified_insns=%d\n", name, insns)
			c.Close()
		}
		if failed != 0 {
			return fmt.Errorf("%d of %d programs failed to load", failed, len(names))
		}
		fmt.Printf("PASS: %d programs loaded individually on %s\n", len(names), release)
		return nil
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{LogSizeStart: 1 << 20},
	})
	if err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			return fmt.Errorf("load failed: %w\n--- verifier tail ---\n%s", err, tail(fmt.Sprintf("%+v", ve), 60))
		}
		return fmt.Errorf("load failed: %w", err)
	}
	defer coll.Close()
	for _, name := range names {
		info, err := coll.Programs[name].Info()
		if err != nil {
			return err
		}
		insns, _ := info.VerifiedInstructions()
		fmt.Printf("loaded %-52s verified_insns=%d\n", name, insns)
	}
	fmt.Printf("PASS: %d programs loaded on %s (load only; nothing attached or run)\n", len(names), release)
	return nil
}

// exitVerifierReject is the exit status of a load the kernel rejected.
const exitVerifierReject = 3

// exitTargetMissing is the exit status of an object with an attach target
// the kernel's BTF does not have: the kernel cannot run it.
const exitTargetMissing = 4

var errTargetMissing = errors.New("the kernel BTF has no attach target of a program")

// missingTargets returns "<program> <target kind> <name>" for each program,
// in names order, whose attach target is not in the kernel BTF: the same
// lookup as the loader's (bpf_lsm_<hook>, the fentry/fexit/fmod_ret
// function, btf_trace_<tracepoint>), in vmlinux and then in the BTF of the
// loaded modules. A name with several matches is left to the loader. When the
// module BTF cannot be read, nothing is reported missing and the error is
// returned: a read error is not a missing target.
func missingTargets(spec *ebpf.CollectionSpec, names []string, kernel *btf.Spec, modules func() ([]*btf.Spec, error)) ([]string, error) {
	var out []string
	var mods []*btf.Spec
	loaded := false
	for _, name := range names {
		p := spec.Programs[name]
		var kind, typeName string
		var fn *btf.Func
		var td *btf.Typedef
		var target any = &fn
		switch {
		case p.Type == ebpf.LSM:
			kind, typeName = "lsm", "bpf_lsm_"+p.AttachTo
		case p.Type == ebpf.Tracing && (p.AttachType == ebpf.AttachTraceFEntry || p.AttachType == ebpf.AttachTraceFExit || p.AttachType == ebpf.AttachModifyReturn):
			kind, typeName = "function", p.AttachTo
		case p.Type == ebpf.Tracing && p.AttachType == ebpf.AttachTraceRawTp:
			kind, typeName, target = "raw_tp", "btf_trace_"+p.AttachTo, &td
		default:
			continue
		}
		if err := kernel.TypeByName(typeName, target); !errors.Is(err, btf.ErrNotFound) {
			continue
		}
		if !loaded {
			var err error
			if mods, err = modules(); err != nil {
				return nil, err
			}
			loaded = true
		}
		found := false
		for _, m := range mods {
			if err := m.TypeByName(typeName, target); !errors.Is(err, btf.ErrNotFound) {
				found = true
				break
			}
		}
		if !found {
			out = append(out, fmt.Sprintf("%s %s %s", name, kind, p.AttachTo))
		}
	}
	return out, nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, errTargetMissing) {
			os.Exit(exitTargetMissing)
		}
		if verifierRejected(err) {
			fmt.Println("VERIFIER-REJECT the kernel verifier rejected the object")
			os.Exit(exitVerifierReject)
		}
		os.Exit(1)
	}
}

// verifierRejected reports whether err is an *ebpf.VerifierError: the kernel
// verifier rejected the object (a program, or the object's BTF).
func verifierRejected(err error) bool {
	var ve *ebpf.VerifierError
	return errors.As(err, &ve)
}

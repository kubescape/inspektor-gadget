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

//go:build linux

package utils

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// nestedChildEnv makes a test binary act as the child of StartNestedChild
// instead of running its tests. The value is a comma separated list of
// actions, done in order:
//
//	unshare             move to a new mount namespace
//	exec=<path>         start <path> with the argument given after it
//	                    ("exec=/bin/echo,marker") and wait for it
//	udp=<addr>=<hex>    send one UDP datagram
//
// After the actions the child prints "ready <first> <last>", the mount
// namespace ids before and after the actions. It then does the actions it
// reads from its stdin, one list per line, and answers each line with "done".
// It runs (and keeps its sockets open) until its stdin is closed.
const nestedChildEnv = "IG_TEST_NESTED_CHILD"

func init() {
	// The variable being set is what counts, also with an empty value (no
	// actions). A child that went on to run the tests would start children
	// of its own, without end.
	spec, isChild := os.LookupEnv(nestedChildEnv)
	if !isChild {
		return
	}
	if err := runNestedChild(spec); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func threadMntns() (uint64, error) {
	var st syscall.Stat_t
	if err := syscall.Stat("/proc/thread-self/ns/mnt", &st); err != nil {
		return 0, err
	}
	return st.Ino, nil
}

// nestedChildConns are the sockets of the udp actions, kept open while the
// child runs.
var nestedChildConns []net.Conn

func doNestedChildActions(spec string) error {
	var actions []string
	if spec != "" {
		actions = strings.Split(spec, ",")
	}
	for i := 0; i < len(actions); i++ {
		name, arg, _ := strings.Cut(actions[i], "=")
		switch name {
		case "unshare":
			if err := syscall.Unshare(syscall.CLONE_NEWNS); err != nil {
				return fmt.Errorf("unshare: %w", err)
			}
		case "exec":
			i++
			if i >= len(actions) {
				return fmt.Errorf("exec without argument")
			}
			// Started from this thread, so in its mount namespace.
			p, err := os.StartProcess(arg, []string{arg, actions[i]}, &os.ProcAttr{})
			if err != nil {
				return fmt.Errorf("exec: %w", err)
			}
			if _, err := p.Wait(); err != nil {
				return err
			}
		case "udp":
			addr, payloadHex, _ := strings.Cut(arg, "=")
			payload, err := hex.DecodeString(payloadHex)
			if err != nil {
				return err
			}
			conn, err := net.Dial("udp", addr)
			if err != nil {
				return err
			}
			nestedChildConns = append(nestedChildConns, conn)
			if _, err := conn.Write(payload); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unknown action %q", actions[i])
		}
	}
	return nil
}

func runNestedChild(spec string) error {
	// Namespaces belong to a thread: everything happens on this one.
	runtime.LockOSThread()

	first, err := threadMntns()
	if err != nil {
		return err
	}
	if err := doNestedChildActions(spec); err != nil {
		return err
	}
	last, err := threadMntns()
	if err != nil {
		return err
	}
	fmt.Printf("ready %d %d\n", first, last)

	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		if err := doNestedChildActions(scanner.Text()); err != nil {
			return err
		}
		fmt.Println("done")
	}
	return scanner.Err()
}

// NestedChildExec is the action of StartNestedChild that runs path with one
// argument.
func NestedChildExec(path, arg string) string {
	return "exec=" + path + "," + arg
}

// NestedChildUDP is the action of StartNestedChild that sends payload in one
// UDP datagram to addr.
func NestedChildUDP(addr string, payload []byte) string {
	return "udp=" + addr + "=" + hex.EncodeToString(payload)
}

// NestedChildUnshare is the action of StartNestedChild that moves the child to
// one more mount namespace.
const NestedChildUnshare = "unshare"

// NestedChild is a process that simulates a process of a nested container.
type NestedChild struct {
	Pid int
	// FirstMntnsID is the mount namespace the child was started in,
	// MntnsID the one it is in after its actions. They differ when the
	// actions include NestedChildUnshare.
	FirstMntnsID uint64
	MntnsID      uint64
	// Comm is the command name of the process, as the kernel reports it.
	Comm string

	stop   func()
	stdin  io.Writer
	stdout *bufio.Reader
}

// Do makes the running child do more actions, in the mount namespace it is
// in, and waits until they are done.
func (c *NestedChild) Do(t testing.TB, actions ...string) {
	t.Helper()
	_, err := fmt.Fprintln(c.stdin, strings.Join(actions, ","))
	require.NoError(t, err)
	line, err := c.stdout.ReadString('\n')
	require.NoError(t, err, "the nested child did not do %v", actions)
	require.Equal(t, "done\n", line)
}

// Stop ends the child and waits for it. It is also called when the test ends.
func (c *NestedChild) Stop() {
	c.stop()
}

// StartNestedChild starts a copy of the test binary from the thread of the
// runner, in a new mount namespace created from the runner's: the way a
// container runtime inside a container starts a nested container. The child
// does the given actions (NestedChildExec, NestedChildUDP,
// NestedChildUnshare) and then runs until the test ends.
//
// The child gets its mount namespace with unshare(), after the fork.
// StartNestedChildClone is the same with clone().
//
// The test must run in the host PID namespace: Pid is compared with the PIDs
// eBPF programs report.
func StartNestedChild(t testing.TB, runner *Runner, actions ...string) *NestedChild {
	t.Helper()
	return startNestedChild(t, runner, &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}, actions)
}

// StartNestedChildClone is StartNestedChild with a child that is created in
// its mount namespace, by clone() with CLONE_NEWNS.
func StartNestedChildClone(t testing.TB, runner *Runner, actions ...string) *NestedChild {
	t.Helper()
	return startNestedChild(t, runner, &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNS}, actions)
}

func startNestedChild(t testing.TB, runner *Runner, attr *syscall.SysProcAttr, actions []string) *NestedChild {
	t.Helper()

	cmd := exec.Command("/proc/self/exe")
	cmd.Env = append(os.Environ(), nestedChildEnv+"="+strings.Join(actions, ","))
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = attr
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)

	// The fork happens on the thread of the runner, so the child is created
	// in the mount namespace of the runner before it unshares.
	require.NoError(t, runner.Run(cmd.Start), "starting the nested child")

	stopped := false
	child := &NestedChild{Pid: cmd.Process.Pid, stdin: stdin, stdout: bufio.NewReader(stdout)}
	child.stop = func() {
		if stopped {
			return
		}
		stopped = true
		stdin.Close()
		cmd.Wait()
	}
	t.Cleanup(child.stop)

	line, err := child.stdout.ReadString('\n')
	require.NoError(t, err, "the nested child did not get ready")
	_, err = fmt.Sscanf(line, "ready %d %d\n", &child.FirstMntnsID, &child.MntnsID)
	require.NoError(t, err, "unexpected line from the nested child: %q", line)

	comm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", child.Pid))
	require.NoError(t, err)
	child.Comm = strings.TrimSpace(string(comm))

	return child
}

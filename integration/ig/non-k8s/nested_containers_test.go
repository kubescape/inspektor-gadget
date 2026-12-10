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

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	nestedOuterImage = "docker:dind"
	nestedInnerImage = "ghcr.io/inspektor-gadget/ci/busybox:latest"
	nestedDomain     = "nested-test.example.com"
	// nestedDeepName is the Docker-in-Docker container inside the outer one.
	nestedDeepName = "nested-dind"
)

// nestedEvent has the fields of trace_exec and trace_dns events that the test
// looks at.
type nestedEvent struct {
	Args    string `json:"args"`
	Name    string `json:"name"`
	Runtime struct {
		ContainerName string `json:"containerName"`
	} `json:"runtime"`
	Proc struct {
		Comm string `json:"comm"`
	} `json:"proc"`
}

// nestedGadgetImage returns the image of a gadget, with the repository and
// tag the other gadget tests use.
func nestedGadgetImage(gadget string) string {
	if repository := os.Getenv("GADGET_REPOSITORY"); repository != "" {
		gadget = repository + "/" + gadget
	}
	if tag := os.Getenv("GADGET_TAG"); tag != "" {
		gadget = gadget + ":" + tag
	}
	return gadget
}

// igRun is a running "ig run" whose events are collected while it runs.
type igRun struct {
	cmd    *exec.Cmd
	mu     sync.Mutex
	events []nestedEvent
	done   chan struct{}
}

func startIgRun(t *testing.T, gadget, container string, nested bool) *igRun {
	t.Helper()

	args := []string{"run", nestedGadgetImage(gadget), "-o", "json", "--runtimes=docker", "-c", container}
	// As for the unit tests of the gadgets (pkg/testing/gadgetrunner).
	if verify := strings.ToLower(os.Getenv("IG_VERIFY_IMAGE")); verify == "true" || verify == "false" {
		args = append(args, "--verify-image="+verify)
	}
	if publicKey := os.Getenv("IG_PUBLIC_KEY"); publicKey != "" {
		args = append(args, "--public-keys="+publicKey)
	}
	if registry := os.Getenv("GADGET_INSECURE_REGISTRY"); registry != "" {
		args = append(args, "--insecure-registries="+registry)
	}
	if nested {
		args = append(args, "--nested-containers")
	}

	r := &igRun{cmd: exec.Command("./ig", args...), done: make(chan struct{})}
	r.cmd.Stderr = os.Stderr
	stdout, err := r.cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, r.cmd.Start())

	go func() {
		defer close(r.done)
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
		for scanner.Scan() {
			var ev nestedEvent
			if json.Unmarshal(scanner.Bytes(), &ev) != nil {
				continue
			}
			// trace_exec separates the arguments with a non-breaking space.
			ev.Args = strings.ReplaceAll(ev.Args, "\u00a0", " ")
			r.mu.Lock()
			r.events = append(r.events, ev)
			r.mu.Unlock()
		}
	}()
	t.Cleanup(r.stop)
	return r
}

func (r *igRun) stop() {
	r.cmd.Process.Signal(syscall.SIGINT)
	<-r.done
	r.cmd.Wait()
}

// find returns the events that match.
func (r *igRun) find(match func(ev nestedEvent) bool) []nestedEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var found []nestedEvent
	for _, ev := range r.events {
		if match(ev) {
			found = append(found, ev)
		}
	}
	return found
}

// waitFor runs generate (if any) and looks for a matching event, once per
// second, until one is found or the timeout expires.
func (r *igRun) waitFor(timeout time.Duration, generate func(), match func(ev nestedEvent) bool) bool {
	deadline := time.Now().Add(timeout)
	for {
		if generate != nil {
			generate()
		}
		if len(r.find(match)) > 0 {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Second)
	}
}

// TestNestedContainers checks the nested-containers option on a
// Docker-in-Docker container: processes and DNS queries of the containers
// that the inner Docker daemon starts are traced and attributed to the outer
// container. Without the option, only the outer container itself is traced.
//
// One of the nested containers is itself a privileged Docker-in-Docker
// container that shares the cgroup namespace of the outer one, as a
// privileged container does on Kubernetes: the cgroups of its containers are
// beside its own, not below. A container that it starts is two levels down.
func TestNestedContainers(t *testing.T) {
	if *runtime != "docker" {
		t.Skip("the test starts its outer container with docker")
	}
	cn := "test-nested-containers"
	docker := func(args ...string) (string, error) {
		out, err := exec.Command("docker", args...).CombinedOutput()
		return string(out), err
	}
	// inOuter runs a shell command in the outer container. The commands of
	// the test are allowed to fail: a lookup of a name that does not exist
	// fails after its query was sent.
	inOuter := func(shellCmd string) {
		docker("exec", cn, "sh", "-c", shellCmd)
	}

	docker("rm", "-f", cn)
	out, err := docker("run", "-d", "--privileged", "--name", cn, "-e", "DOCKER_TLS_CERTDIR=", nestedOuterImage)
	require.NoError(t, err, "starting the outer container: %s", out)
	t.Cleanup(func() { docker("rm", "-f", cn) })

	// Wait for the inner Docker daemon, and pull the image of the nested
	// containers before anything is traced.
	require.Eventually(t, func() bool {
		_, err := docker("exec", cn, "docker", "info")
		return err == nil
	}, time.Minute, time.Second, "the inner Docker daemon did not start")
	out, err = docker("exec", cn, "docker", "pull", nestedInnerImage)
	require.NoError(t, err, "pulling the image of the nested containers: %s", out)
	inOuter(fmt.Sprintf("mkdir -p /b && printf 'FROM %s\\nRUN /bin/echo marker-build\\n' > /b/Dockerfile", nestedInnerImage))

	// The second Docker daemon, in a nested container.
	out, err = docker("exec", cn, "docker", "run", "-d", "--privileged", "--cgroupns=host",
		"--name", nestedDeepName, "-e", "DOCKER_TLS_CERTDIR=", nestedOuterImage)
	require.NoError(t, err, "starting the nested Docker-in-Docker container: %s", out)
	require.Eventually(t, func() bool {
		_, err := docker("exec", cn, "docker", "exec", nestedDeepName, "docker", "info")
		return err == nil
	}, 2*time.Minute, time.Second, "the nested Docker daemon did not start")
	out, err = docker("exec", cn, "docker", "exec", nestedDeepName, "docker", "pull", nestedInnerImage)
	require.NoError(t, err, "pulling the image in the nested Docker daemon: %s", out)

	// Where each marker runs.
	inNested := func(extraArgs, cmd string) string {
		return fmt.Sprintf("docker run --rm %s %s sh -c '%s'", extraArgs, nestedInnerImage, cmd)
	}
	workload := []string{
		"/bin/echo marker-direct; nslookup direct." + nestedDomain,
		inNested("", "/bin/echo marker-run; nslookup bridge."+nestedDomain),
		inNested("--network host", "/bin/echo marker-hostnet; nslookup hostnet."+nestedDomain),
		"docker build --no-cache -q /b",
		"docker exec " + nestedDeepName + " " + inNested("", "/bin/echo marker-deep; nslookup deep."+nestedDomain),
	}

	type marker struct {
		name string
		// nested: the marker comes from a nested container.
		nested bool
		match  func(ev nestedEvent) bool
	}
	execMarker := func(name string, nested bool) marker {
		return marker{name: name, nested: nested, match: func(ev nestedEvent) bool {
			return ev.Args == "/bin/echo marker-"+name
		}}
	}
	dnsMarker := func(name string, nested bool) marker {
		return marker{name: name, nested: nested, match: func(ev nestedEvent) bool {
			return strings.HasPrefix(ev.Name, name+"."+nestedDomain+".")
		}}
	}

	gadgets := []struct {
		name string
		// ready generates an event of the outer container, to know when the
		// gadget traces.
		ready   string
		markers []marker
	}{
		{
			name:  "trace_exec",
			ready: "/bin/echo marker-ready",
			markers: []marker{
				execMarker("ready", false),
				execMarker("direct", false),
				execMarker("run", true),
				execMarker("hostnet", true),
				execMarker("build", true),
				execMarker("deep", true),
			},
		},
		{
			name:  "trace_dns",
			ready: "nslookup ready." + nestedDomain,
			markers: []marker{
				dnsMarker("ready", false),
				dnsMarker("direct", false),
				dnsMarker("bridge", true),
				dnsMarker("hostnet", true),
				dnsMarker("deep", true),
			},
		},
	}

	for _, gadget := range gadgets {
		for _, nested := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/nested=%v", gadget.name, nested), func(t *testing.T) {
				ig := startIgRun(t, gadget.name, cn, nested)

				ready := gadget.markers[0]
				require.True(t, ig.waitFor(time.Minute, func() { inOuter(gadget.ready) }, ready.match),
					"the gadget did not trace the outer container")

				for _, cmd := range workload {
					inOuter(cmd)
				}

				for _, m := range gadget.markers[1:] {
					if !nested && m.nested {
						continue
					}
					require.True(t, ig.waitFor(30*time.Second, nil, m.match), "marker %q was not traced", m.name)
				}
				// Events are buffered: give the ones that must not be there
				// the time to arrive.
				time.Sleep(3 * time.Second)

				for _, m := range gadget.markers[1:] {
					found := ig.find(m.match)
					if !nested && m.nested {
						require.Empty(t, found, "marker %q of a nested container was traced without the option", m.name)
						continue
					}
					for _, ev := range found {
						require.Equal(t, cn, ev.Runtime.ContainerName,
							"marker %q must be attributed to the outer container", m.name)
					}
				}

				if gadget.name == "trace_dns" && nested {
					// A nested container that shares the network namespace has
					// a socket record: the event carries its process. A bridged
					// one has none.
					hostnet := ig.find(func(ev nestedEvent) bool {
						return strings.HasPrefix(ev.Name, "hostnet."+nestedDomain+".") && ev.Proc.Comm == "nslookup"
					})
					require.NotEmpty(t, hostnet, "the query of the host network container must carry its process")
				}
			})
		}
	}
}

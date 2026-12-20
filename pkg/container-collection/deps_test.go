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

package containercollection_test

import (
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/common"
)

// heavyImportPrefixes are the packages a binary that only handles containers
// must not link in: the Kubernetes client and API objects, the ECS SDK, the
// container runtime clients and the rest of the collection.
var heavyImportPrefixes = []string{
	"k8s.io/client-go/",
	"k8s.io/api/",
	"k8s.io/kubelet/",
	"github.com/aws/",
	"github.com/containerd/",
	"google.golang.org/grpc",
	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-utils",
	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-hook",
	"github.com/inspektor-gadget/inspektor-gadget/pkg/k8sutil",
	"github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection\n",
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/common\n",
}

// TestTypesAreLight checks that the packages defining the container types
// (Container, the pubsub event, the selector) and the k8s inventory types
// (SlimPod) import none of heavyImportPrefixes, so they can be used without
// the collection or the inventory cache.
func TestTypesAreLight(t *testing.T) {
	for _, typ := range []reflect.Type{
		reflect.TypeOf(containercollection.Container{}),
		reflect.TypeOf(containercollection.PubSubEvent{}),
		reflect.TypeOf(containercollection.ContainerSelector{}),
		reflect.TypeOf(common.SlimPod{}),
	} {
		t.Run(typ.Name(), func(t *testing.T) {
			requireNoHeavyDeps(t, typ.PkgPath())
		})
	}
	for _, pkg := range []string{
		"github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection/containertypes",
		"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/common/slimtypes",
	} {
		t.Run(pkg[strings.LastIndex(pkg, "/")+1:], func(t *testing.T) {
			requireNoHeavyDeps(t, pkg)
		})
	}
}

func requireNoHeavyDeps(t *testing.T, pkg string) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go tool not found")
	}
	cmd := exec.Command("go", "list", "-deps", pkg)
	cmd.Env = append(os.Environ(), "GOOS=linux")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps %s: %v\n%s", pkg, err, out)
	}
	deps := string(out)
	var heavy []string
	for _, dep := range strings.Split(deps, "\n") {
		for _, prefix := range heavyImportPrefixes {
			if strings.HasPrefix(dep+"\n", prefix) {
				heavy = append(heavy, dep)
				break
			}
		}
	}
	if len(heavy) > 0 {
		t.Errorf("%s imports %d heavy packages (of %d), e.g. %s",
			pkg, len(heavy), strings.Count(deps, "\n"), strings.Join(heavy[:min(len(heavy), 5)], ", "))
	}
}

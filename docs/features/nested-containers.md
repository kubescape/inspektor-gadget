# Events of nested containers

A gadget that is filtered on a container drops the events of a container
started inside it (Docker-in-Docker, an image build step): the nested
container has a mount namespace of its own, and the filter
(`gadget_should_discard_mntns_id()` in `include/gadget/mntns_filter.h`) only
knows the mount namespaces of the containers in the container collection.

Mount namespaces have no parent in the kernel. Inspektor Gadget records the
relation itself, when a namespace is created.

## The tracker

`pkg/nestedcontainers` loads three small eBPF programs, once for the process
(`Start()`):

| Program | Attached to | What it does |
| --- | --- | --- |
| `ig_mntns_copy_e`, `ig_mntns_copy_x` | `copy_mnt_ns` (kprobe and kretprobe) | When a task creates a mount namespace (`clone` or `unshare` with `CLONE_NEWNS`), records `new ID -> ID of the namespace the task was in` |
| `ig_mntns_free` | `free_mnt_ns` (kprobe) | Deletes the entry of the freed namespace. Mount namespace IDs are reused quickly |

The map is `gadget_nested_mntns_map` (`nestedcontainers.MapSpec`, `Map()`).

A namespace created from the mount namespace of the host is not recorded: that
is an ordinary container. So the map only holds the namespaces created inside
containers: one entry per nested container, and one per `unshare -m` in a
container.

A container runtime inside a container starts a nested container from its own
mount namespace, which is the one of the outer container. This does not depend
on cgroups: a privileged container on Kubernetes shares the cgroup namespace
of the host, and its nested containers get cgroups beside its own, not below.

User space reads the relation with `Parent()` and `Resolve()`, which follows
the chain upwards for `MaxDepth` (4) steps. `ForgetBelow()` deletes the entries
below a namespace.

### Namespaces that already exist

`Start()` also scans `/proc` (`edgesFromProcs()`): a mount namespace gets the
mount namespace of the parent of a process that runs in it. A namespace with a
process whose parent is in the host namespace is an ordinary container and
gets no entry. This is a guess by process parent, used only for namespaces
created before the tracker started. What the eBPF programs record is not
overwritten.

## The filter

`gadget_should_discard_mntns_id()` keeps an event when its mount namespace is
in `gadget_mntns_filter_map`, as before. When the variable
`gadget_filter_nested` is set, it also keeps the event when one of the
ancestors of the mount namespace is in that map. It follows
`gadget_nested_mntns_map` upwards for `GADGET_NESTED_MAX_DEPTH` (4) steps.

Every gadget that filters by container uses this function, so all of them
handle nested containers: the ones that filter on the current task
(`gadget_should_discard_data_current()`), the ones that call it directly, and
the network gadgets, which filter on the mount namespace stored for a socket.

An event of a nested container keeps its own mount namespace ID.

The map of a gadget is replaced with the map of the tracker by the eBPF
operator, like the mount namespace filter map, when the gadget context has
the variables `gadgets.NestedMntNsMapName` and `gadgets.FilterNestedName`.
Without them the gadget loads its own map with a single entry
(`shrinkUnusedNestedMap()`) and never reads it. A gadget image built before
the option existed does not declare the map or the variable and ignores both.

An event that is dropped costs one more map lookup: for the mount namespace of
the host or of an ordinary container, the first lookup in the nested map finds
nothing.

## Network gadgets

A network gadget (`trace_dns`, `trace_sni`, `tcpdump`, ...) is attached to the
network namespace of each selected container, and filters a packet on the
socket record of the socket enricher
(`gadget_should_discard_data_by_skb()` in `include/gadget/filter.h`).

| Nested container | What happens |
| --- | --- |
| Shares the network namespace of the selected container | Its socket has a record with its own mount namespace, and the filter above resolves it. The event has the process of the nested container |
| Has a network namespace of its own (a Docker bridge network, an image build step) | Its packets are forwarded through the network namespace of the selected container, where no socket matches them. With `gadget_filter_nested` set, a packet without socket record is kept. The event has no process fields |

A process filter (pid, tid, uid, gid, command name) still drops a packet
without socket record: there is no process to compare.

Keeping these packets is not limited to nested containers. With the option, a
gadget shows every packet without socket record that passes the network
namespaces it is attached to. For a selected container that uses the network
namespace of the host, this is all the traffic that the node forwards.

## The option

Both container managers have the global parameter `nested-containers`
(`localmanager.NestedContainers`, `kubemanager.ParamNestedContainers`), off by
default:

```bash
sudo ig run trace_exec --nested-containers -c mycontainer
```

With the option, the manager starts the tracker when it is initialized
(`nestedcontainers.StartOrWarn()`) and stops it when it is closed. For each
gadget that is filtered by container it calls `nestedcontainers.SetFilterVars()`
beside the mount namespace filter. That function sets the two variables only
while the tracker runs.

If the tracker cannot start, one warning is logged and the gadgets run and
filter as without the option.

A program that creates the manager with its own collections
(`NewLocalManager()`, `NewKubeManager()`) skips the initialization of the
manager, and so the parameter. It calls `nestedcontainers.Start()` itself, and
the gadgets then get the variables the same way.

## Container fields of the events

An event of a nested container gets the fields of the container it runs
inside (container name and ID, pod, namespace): when the mount namespace of an
event belongs to no container, `EnrichByMntNs()` and `EnrichEventByMntNs()` of
the container collection ask `LookupContainerByNestedMntns()`, which follows
the map of the tracker up to the first namespace that is a container of the
collection.

`LookupContainerByMntns()` is not changed and does not return a container for
a nested namespace: its callers act on the container that owns the namespace.

When a container is removed from the collection, the entries below its mount
namespace are deleted (`ForgetBelow()`), and its nested namespaces resolve to
nothing. Events of a nested container that arrive after its outer container
was removed are not enriched.

## Cost

Measured with the eBPF run time statistics of the kernel on `trace_exec`,
filtered on one container, for 20,000 executions of a host process (events
that the filter drops), three rounds each, kernel 6.8, x86-64:

| | `ig_execve_e` (the program that filters), average per run |
| --- | --- |
| Without the option | 284 to 370 ns |
| With the option | 364 to 379 ns |

The difference is within the noise of the measurement. The programs of the
tracker run only when a mount namespace is created or freed.

## Tests

| Test | What it covers |
| --- | --- |
| `pkg/nestedcontainers` (`TestTracker`, `TestTrackerScan`, `TestResolve`, `TestEdgesFromProcs`, `TestStartOrWarnFailure`) | The tracker, the scan of `/proc`, the chain walk, a tracker that cannot start |
| `TestTraceExecNested` (`gadgets/trace_exec/test/unit`) | The filter: option off, on, a chain of two namespaces, a gadget that does not select the ancestor |
| `TestTraceDnsNested` (`gadgets/trace_dns/test/unit`) | The packet filter: a socket in the same network namespace, a packet without socket record, a process filter |
| `TestShrinkUnusedNestedMap` (`pkg/operators/ebpf`) | The one-entry map without the option |
| `TestEnrichNestedMntns`, `TestEnrichEventByNestedMntns` (`pkg/container-collection`) | Container fields of nested events |
| `TestLocalManagerNestedContainers` (`pkg/operators/localmanager`) | The parameter starts and stops the tracker |
| `TestNestedContainers` (`integration/ig/non-k8s`) | End to end on Docker-in-Docker with `trace_exec` and `trace_dns`: `docker run`, `docker run --network host`, `docker build`, and a container of a second, privileged Docker-in-Docker that shares the cgroup namespace (two levels) |

The unit tests need root and the host PID namespace. They start a copy of the
test binary in a new mount namespace as the nested process
(`utils.StartNestedChild()`).

Gadget images built before the option existed (`trace_exec` and `trace_dns`
of v0.58.1) were run with the option on: they load, and trace the selected
container only.

## Checked by hand on Kubernetes

A privileged `docker:dind` pod on a Kubernetes 1.34 node (containerd 1.7.28,
kernel 6.12, cgroup v2). The container is in the cgroup namespace of the host,
and its Docker daemon creates the cgroups of nested containers beside the
cgroup of the pod. `ig` built from this change ran on the node with
`--runtimes containerd -c dind`:

| Activity inside the pod | Without the option | With `--nested-containers` |
| --- | --- | --- |
| A process of the pod itself | traced | traced |
| `docker run` (bridge network): process and DNS query | dropped | traced. The DNS event has no process fields |
| `docker run --network host`: process and DNS query | dropped | traced, with the process |
| `docker build`, a `RUN` step: process | dropped | traced |

All events carry the container and pod of the outer container.

## Limits

- `Start()` needs the host PID namespace: the mount namespace of the host is
  read from process 1.
- `free_mnt_ns` is a static kernel function. On a kernel build that inlines
  it, `Start()` fails and nothing is loaded.
- A nested process whose parents ended before the tracker started is not found
  by the scan.
- If the outer namespace is freed while a nested one still exists, the entry
  of the nested one names an ID that can be given to another namespace.
- Namespaces more than `MaxDepth` (4) levels below a selected container are
  not followed.
- A process that enters the mount namespace of a container with `setns` and
  then creates a namespace is recorded below that container.
- Not tried: containerd or podman as the inner runtime, arm64 at run time,
  kernels older than 6.8.

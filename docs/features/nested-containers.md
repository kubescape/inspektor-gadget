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

### Limits

- `Start()` needs the host PID namespace: the mount namespace of the host is
  read from process 1.
- `free_mnt_ns` is a static kernel function. On a kernel build that inlines
  it, `Start()` fails and nothing is loaded.
- A nested process whose parents ended before the tracker started is not found
  by the scan.
- If the outer namespace is freed while a nested one still exists, the entry
  of the nested one names an ID that can be given to another namespace.

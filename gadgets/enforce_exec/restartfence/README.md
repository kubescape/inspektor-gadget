# Exec restart fence

This independent IG object is not part of the exact-pinned product ELF.
It guards host cgroup-v2 **pod** subtrees when the agent has not attested
takeover. A fenced Strict exec returns EPERM. Audit execs are not blocked
by this guard and are counted. No timeout releases the fence.

## Integration order

1. Open and attest the fence before attaching the product engine. Use the
   embedded ELF from `Object` on a supported target. A pin mismatch, a
   graph that is present but not adoptable, or a failed registration is a
   readiness refusal, not a signal to continue without the fence. The
   designated start (`OpenDesignated`) classifies only three errors as "no
   fence on this node": `ErrGraphAbsent`, `ErrUnsupportedNode` and
   `ErrRetired`; see its doc comment. A missing graph parent is
   `ErrGraphAbsent` only when the deepest existing ancestor is on bpffs: under
   a `/sys/fs/bpf` that is not bpffs (host bpffs not mounted) the host's graph
   may exist unseen, so that is a plain error. Likewise only v1/hybrid
   `/proc/self/cgroup` membership is `ErrUnsupportedNode`; unified membership
   with a `/sys/fs/cgroup` that is not cgroup2 (a hidden host mount) is a
   plain error.
2. Register with a one-use kernel challenge. A new incarnation does not
   un-fence existing workloads. Resolve trusted host pod and container
   cgroup-v2 descriptors; PublishCensus publishes the pod mark and known
   sibling classes in one immutable row. Independently managed container
   roots must be verified non-overlapping, including while the owner is
   down. Census validation can reject known overlaps; it cannot prove
   where the runtime will create an undiscovered root. Ordinary
   descendants within a verified root keep its classification.
3. MoveChild releases only an exact Strict or Audit child after its
   committed product generation has been attested. Unknown descendants
   cannot inherit another child's handover. Mixed scopes use a Strict
   fallback; Audit fallback requires evidence that Strict is impossible.
4. RefenceChild before potentially destructive live product operations.
   CommitPolicyWithdrawal may set a child Off only after authoritative
   policy removal and native route withdrawal. Discovery loss does not
   authorize Off. Serialize attestation with native mutation.
   A class change of a live route needs no refence. Refused class changes
   do not replace last-good classification. A committed change replaces
   it: strengthen before the kernel flip, weaken only after it is attested.
   StrengthenChild sets a managed Audit child Strict in place, keeping its
   handover, under a Strict fallback; then MoveChild to the attested Strict
   generation. CommitClassWeaken sets a child Audit and binds it to the
   attested, committed Audit generation in one update: after a Strict to
   Audit commit, or to roll back a refused Audit to Strict change. Between
   the two, publish the child Strict in the census: the census never
   weakens a child, and it still strengthens a handed-over child only after
   RefenceChild. Neither operation changes the pod fallback.
5. Arm and verify before withdrawing any product route on shutdown. The
   product hook attaches after this guard so it evaluates first on the
   supported kernels. Close is not an uninstall.
6. Report cumulative outage separately from same-owner reconciliation.
   Remove a child or pod only after proving the physical cgroup is gone.

The pinned exit hook arms on the authenticated process's last thread
(`signal->live == 0`), ahead of descriptor release. The LSM hook also
pre-arms on authenticated self-exec before CLOEXEC, and the exec tracepoint
arms idempotently. Once pre-armed, even an unsuccessful attempt can leave
Strict pods fenced; the same thread group cannot register itself again to
resume. The engine's link FDs must be close-on-exec, must not be passed
to other processes (including by pidfd or independent pins), and agent
threads must not unshare their FD table.

## Pins and uninstall

The standard path is `/sys/fs/bpf/kubescape/fence-v3/` (owner-only 0700
directories; use the host bpffs mount). The frozen manifest is published
last, and load verifies current boot, expected object, attached
links/programs and map identities. Pending or incompatible pins remain
in place; do not infer that an unknown set protects anything, or detach
it on an adoption refusal. V1 and v2 are refused and retained, not
replaced or run alongside v3. Hot version migration is not implemented.
The loader checks the named v3 BTF accounting layout before any attach,
not only the same-sized map geometry, and scans pinned rows against the
last issued incarnation before adoption.

`Lift` is reserved for an explicitly authorized Helm pre-delete hook.
It latches retirement in the pinned state even if the running agent still
has open link FDs; the normal start/restart path cannot undo that decision.
The retired graph stays pinned as a tombstone. Normal `Open` and the
designated start never treat retirement as permission to replace a pin set.
Only the node-local provisioner removes a tombstone, and only when its caller
asks for it (see "Node-local provisioning"); manual removal (see "Emergency
removal (break-glass)") also clears it. Either way, enforcement returns only
with a fresh graph that the provisioner creates and records for this boot.

Retirement is never rolled back. `RetireDesignatedByOwner` returns a receipt
only when the retirement value was written and read back. An error does not
prove that the fence is still armed: an error before the write (lock
contention, a failed confirmation or authority recheck) leaves the graph
unchanged (armed, unless it was already retired), but once the write is
issued (the commit point) the graph may already be retired, so an error from
the readback or from the cleanup that follows (closing the graph, unlocking
its parent) leaves its state unknown. A caller that gets an error must read
the enrolled graph's state back through the designated start, which refuses
a retired enrolled graph with `ErrRetired`, before it reports the node as
protected or retries. `Open` and `Register` use the legacy `fence-v3` graph
and do not check the enrolled graph.

Only the owner path ships: node-agent calls `RetireDesignatedByOwner` and
supplies the authorization recheck. The helper path (`RunEnrolledPreDelete`)
binds the enrollment's release revision (`internal/fenceretire/intent_linux.go`),
so it refuses after any `helm upgrade`, and the successor-selector publisher
(the `fence_selector_publisher` tag) is not linked into node-agent. Neither
is a supported uninstall path.

## Node-local provisioning

The designated build's graph (`EnrolledGraphRoot`,
`/sys/fs/bpf/kubescape/fence-v3-enrolled-v1`) is created on each node, once
per boot, by `ProvisionNodeLocal` (command `cmd/fence-provision`, tags
`fence_retirement_helper,fence_retirement_provisioner`). node-agent runs it as
a separate child process before `OpenDesignated`, so the creation code is not
linked into the serving binary. It takes no root, object, boot or authority
from its caller: it derives the boot ID from `/proc` and uses the embedded
object. Node, namespace and release are diagnostics only.

Each run, in this order:

1. Checks root, reads the boot ID and prepares the record directory
   `/run/kubescape/fence-enrollment-v1/` (host tmpfs; created 0700 if
   missing; every component owned by root and not group/other writable).
2. Checks the node before creating anything under bpffs: the embedded object
   for the architecture, BPF LSM in the active LSM list (`$HOST_ROOT` first,
   then `/sys/kernel/security/lsm`), cgroup v2 (v1/hybrid membership is
   refused `cgroup-v1`; a hidden cgroup2 mount is `node-check-failed`). A
   node with the fleet-wide qualification enrollment
   (`/etc/kubescape/fence-retirement`) is refused `fleet-managed` (see
   "Fleet enrollment check" below).
3. Creates the bpffs parent `/sys/fs/bpf/kubescape` if it is missing (only on
   bpffs, 0700, owned by root; an existing parent must already be that) and
   takes its lock without waiting. If the boot ID read while preparing the
   fence input differs from the one read in step 1 (both are runtime reads of
   `/proc/sys/kernel/random/boot_id`, not part of the object), the run is
   refused `boot-mismatch`.
4. Reads this boot's record and checks the fleet-wide enrollment again under
   the lock, so a graph another provisioner created and recorded before this
   run took the lock is seen with its record. Then decides:

| Found | Outcome |
|---|---|
| No `fence-*` entry and no record for this boot | Creates the pristine graph (absence checked before and after a record recheck), then writes `enrollment-<boot>.json` (format 3, 0400, never replaced). `created`. |
| The graph and a record naming it, not retired | `no-op`. A registered, armed or live graph is never changed. |
| A retired graph (state read back as retired) | Refused `retired`, unless the caller passes `ReclaimRetired`: then the counters and graph identity are written to `reclaimed-<boot>-<birth>.json` first (existing evidence with identical bytes is accepted, so an interrupted reclaim resumes; different bytes are refused), the record is removed, then the graph, and a fresh graph is created and recorded. |
| A graph without a record that never registered (last issued incarnation 0, no live owner, empty census) | Reclaimed the same way (no record to remove), then created. |
| A graph without a record that has registered | Refused `graph-without-record`; reboot required. |
| `fence-v3-enrolled-v1_tmp` (pending set) | Reclaimed only if it holds nothing but this object's pins, every link pin is proven its own (below), and its state, owner and census maps prove it never registered (or it is retired and the caller passes `ReclaimRetired`); a link pin without those maps is not provable. Otherwise refused `pending-set`; reboot required. |
| A graph that does not open with this object, boot and manifest | Refused `unadoptable-graph` (for example a different fence object after an upgrade). |
| Any other `fence-*` entry, a record without a graph, or a record naming another graph | Refused (`foreign-entry`, `stale-record`, `record-mismatch`). |

A reclaim first renames a published graph to the pending name, then removes
link pins before map pins, so an interrupted reclaim leaves a pending set that
the next run can still prove and remove. A graph created without its record
(a failed record write) has never registered and is reclaimed by the next run.

A pending set has no manifest, so its pin names prove nothing about what its
link pins hold: root could plant another graph's link pins next to zeroed maps
of the right shape, and unlinking them would detach that graph if they were
its last pins. Before a pending set is reclaimed, each link pin is opened and
must be a link of this object's program with the expected link type and
target, and that program's kernel map IDs must be exactly the IDs of the maps
pinned in the same set that the program references in the ELF (always
including the state and owner maps). The proof then reads those same opened
maps. A pin that is not a link, an unreadable link or program, a duplicated
link or program, or any other map ID refuses the set as `pending-set`
(`pending fence links are not bound to the set's own maps`); nothing is
unlinked. A genuine half-built set (its creator killed after some link pins,
or before publishing) passes: maps are pinned before links, and its programs
were loaded with its own maps. A published graph needs no extra check: its
manifest already names every link, program and map ID and is compared with
the kernel when it is opened.

Before a retired reclaim removes anything it writes the marker
`retired-reclaim-<boot>`, which stays for the rest of the boot. While it
exists, every later reclaim or create this boot (a pending set left by an
interrupted reclaim, a never-registered graph, or no graph at all) is refused
`retired` unless the caller passes `ReclaimRetired` again: an interrupted
reclaim can leave a set, or nothing, that no longer reads as retired, and
the caller's decision must be made afresh. The reclaim checks the run's
context before each removal step (record, rename, link pins, other pins, map
pins, directory); a cancelled run stops there, is refused `canceled`, and the
next run resumes the same reclaim.

Every run returns its outcome (`created`, `no-op` or `refused` with a typed
reason) and the command prints it on stdout. Once the record directory is
trusted (step 1), the outcome is also written to `outcome-<boot>.json`;
`recorded` says whether that write happened and `recordError` why not (for
example a non-root run). The command exits 0 for every printed outcome,
including a refusal; a usage error exits 2, and a failure to print the
outcome exits 3.
A refusal never blocks node-agent: it decides from the outcome and from
`OpenDesignated`'s classified error.

`ReclaimRetired` is the caller's decision. A tombstone exists so that a start
racing an uninstall cannot install a replacement. The race: the uninstall
retires the graph while the DaemonSet still exists, the agent restarts, a
reclaim creates a fresh graph that the agent registers and arms, then the
DaemonSet is deleted; the fresh graph is armed with no owner and keeps Strict
pods fenced. The caller passes `ReclaimRetired` only when all of these hold:

1. No `FenceRetirement` request exists for its namespace and release. If the
   API server cannot be reached, it does not pass the flag.
2. Its own DaemonSet has no `deletionTimestamp`.
3. Its retirement consumer retires any graph it adopted whenever a request
   for its release exists, even one whose status already lists this node as
   done, so a request created after the check still retires the fresh graph.

`OpenDesignated` and `RetireDesignatedByOwner` read this boot's record and,
only when there is none, the fleet-wide qualification enrollment; a node with
both (a record and the fleet directory, checked as below) is refused. The
record is checked for owner root and no group/other write, not for an exact
mode. It is defense in depth, not a boundary against a root process on the
node.

### Fleet enrollment check

The chart does not mount `/etc/kubescape/fence-retirement` into node-agent,
so the check (`NodeRecords.FleetManaged`, used by the provisioner and by the
"both" refusal) looks in two places:

1. `/etc/kubescape/fence-retirement` in the process's own view (a mounted
   fleet directory still counts).
2. When `HOST_ROOT` is set and is not `/`: the same path below the host root
   (node-agent mounts it at `/host`). The provisioner is node-agent's child
   process and inherits `HOST_ROOT`. The path is opened with `openat2`
   `RESOLVE_IN_ROOT` relative to the host root, so a host symlink resolves
   as it would on the host, never into the container's view; the last
   component is not followed.

Either one present means fleet-managed. Only a clean `ENOENT` counts as
absent; any other error (an unreadable or non-directory component, a missing
or relative `HOST_ROOT`, `openat2` unavailable) counts as present and is
reported, so provisioning is refused `fleet-managed` and the designated read
fails rather than reporting "both".

## Read-only inspection (a node-agent without the fence)

A node-agent that runs without the fence (for example with the fence turned
off after an uninstall) must not report a node as Ready while a graph may
still deny exec, but a retired tombstone denies nothing. `InspectNodeGraph`
(tag `fence_retirement_helper`; the provisioner tag is not needed) tells the
two apart without changing anything:

| Result | When |
|---|---|
| `NodeGraphAbsent` | The parent below bpffs is missing, or holds no `fence-*` entry. |
| `NodeGraphRetired` | The only `fence-*` entry is the enrolled graph, it passes the designated start's identity checks for this binary's `Object()` and this boot, and its state is retired. |
| `NodeGraphArmed` | The same checks pass and the state is not retired (never registered, live, or armed): it may deny exec. |
| `NodeGraphUnknown` (with an error) | Anything else: a pending `_tmp` set, a legacy or foreign `fence-*` entry, another object's or boot's graph, a missing or extra pin, a missing parent whose nearest existing ancestor is not bpffs, or a graph that changed during the read. |

It never creates the parent or a pin, never writes a map (the manifest and
map pins are opened `BPF_F_RDONLY`; link pins are opened read-write only
because the kernel refuses read-only link descriptors, and they are only
inspected and closed), and takes no lock. The parent's flock is exclusive and
the provisioner and the retirement refuse when it is held, so even a short
hold here could make them fail. Instead it reads without the lock, then
checks again that the directory it read is still the published one and still
the only `fence-*` entry. Retirement is terminal (no writer replaces the
retired state, and a new graph is published only after the retired one is
reclaimed), so a graph that was retired when read and is still the only
published entry afterwards was retired throughout. A kernel test reclaims
the graph between the read and the recheck (with and without publishing a
fresh one) and gets `NodeGraphUnknown`.

Two limits for callers:

- `NodeGraphAbsent` is not rechecked and trusts the view: the caller must
  make sure `EnrolledGraphRoot`'s bpffs is the host's. node-agent's dormant
  agent checks that the container's `/sys/fs/bpf` is the host bpffs (same
  device) and that its fence parent is the host's own directory (same
  device and inode) before it relies on the result.
- The identity checks use this binary's `Object()`. A tombstone left by
  another fence ELF (an older or newer image, another object digest) reads
  `NodeGraphUnknown`, not `NodeGraphRetired`, until the node reboots (or
  until an agent with that object reclaims it).
- While an inspection runs it holds the graph's link descriptors, and a held
  link stays attached even after its pin is removed. A reclaim that runs
  during the inspection therefore leaves the old programs attached until the
  inspection closes them, which is a matter of milliseconds. They deny
  nothing in a retired graph, and the reclaim itself still succeeds.

## Emergency removal (break-glass)

This is a manual action on one node. It is not an API. Nothing in this
package, node-agent, the chart or any pod-facing interface performs it. It
needs **root on the host** with the host bpffs. A privileged pod with host
mounts, such as `kubectl debug node/...`, is the same host-root capability,
not a product path. On a node where SELinux (or another LSM) enforces, root
is not enough by itself: the shell's security context must also be allowed
to write the fence's BPF maps, which is checked against the context of the
process that **created** the graph, and to unlink bpffs pins. These are
separate permissions. A confined administrator context can be allowed to
remove pins but not to retire the graph. A denied step fails with EACCES or
EPERM. A denied retirement write (step 3) leaves the graph as it was: armed,
unless it was already retired. A denied unlink after a retirement that was
read back leaves the graph retired: it can stay pinned and attached without
enforcing. Read `map_fence_state` back rather than infer the state from
which step failed. The action removes all restart protection on that node.
Use it only when Strict pods on the node must be allowed to exec again and
no authorized uninstall hook can run: for example, the agent is gone or
broken, or there is an incident. The operator procedure, including how to
keep node-agent off the node first, is in node-agent's
[`docs/features/sandbox-policy.md`](https://github.com/kubescape/node-agent/blob/main/docs/features/sandbox-policy.md)
("Emergency removal of exec enforcement on a node"). The cross-repository
links resolve once the respective changes merge. This section states what
each kernel-side action does.

After break-glass or retirement the node runs without exec enforcement
until node-local provisioning creates and records a fresh graph (see
"Re-enabling").

**What keeps the guard on.** The verdict comes only from the pinned maps; no
userspace process is on the exec path. The LSM program stays attached while
anything references its link: the `link_fence_exec` pin, or any open link
descriptor. A registered agent holds one descriptor per link. With no live
owner, every exec in a marked Strict pod returns EPERM, with no time limit.
`Close`, a stopped agent, and a deleted DaemonSet or namespace neither
detach nor lift the guard.

A container that starts or restarts while node-agent is down has a new
cgroup, so it is not a listed child and gets the pod fallback. The fallback
is Strict when any child of the pod is Strict (an Audit fallback with a
Strict child is refused, see `pod_linux.go`). Such a container, even an
Audit or Off one, cannot exec its entrypoint and crash-loops until
node-agent is back and hands it over. This is the intended fail-closed
trade-off, and the one exception to "Audit is never blocked".

| Action | Effect on the node |
|---|---|
| Reboot | bpffs pins and the `/run` records do not survive, so the graph is gone. A designated start opens only an existing enrolled graph: it never creates one. The node-local provisioner creates a fresh graph and record for the new boot when node-agent next starts. |
| Write the retirement value (`2^64-1`) to `map_fence_state` | From the next exec on, `fence_exec` returns the earlier LSM result for every exec, even while other processes hold link descriptors. `Open`, `Register` and the designated start refuse with `ErrRetired`. This is the same kernel state `Lift` writes, but without the hook's authorization. The graph stays attached and pinned as a tombstone. |
| Remove the whole pin directory once no process holds a fence link descriptor | The last link reference is dropped and the programs detach. This is kernel link semantics, not yet verified on the target kernels. Removing a pin is a file operation on bpffs, and detaching a link needs no BPF-object permission, so an LSM that may block the retirement write can still allow this. |
| Remove only some pins | Depends on which pins. Removing only map pins does not detach anything: the programs keep their maps, so the LSM keeps denying, and the easy way to retire the graph is gone. Removing `link_fence_exec` when no process holds a descriptor of that link drops its last reference: the exec guard detaches although other pins remain. Any link pin left behind keeps its program attached. So an incomplete directory proves nothing about enforcement either way: check the links and `map_fence_state`. A leftover directory blocks later opens: an incomplete set is refused as `incomplete/extra fence pins (retained)`, and any other `fence-*` sibling (including `*_tmp`) as `unreconciled fence ABI or pending set`. |
| Rename the directory | Links stay attached; enforcement continues (qualification scenario `abi-skew`). |

**Keep node-agent off the node** before removing anything. node-agent's
document covers this, and it is the default procedure. If you prepare a
label-based exclusion in the chart values, the `DoesNotExist` entry must be
a second entry inside the **same** `matchExpressions` term as
`kubernetes.io/os`. Separate `nodeSelectorTerms` are ORed, so a second term
would not exclude the node:

```yaml
nodeAgent:
  affinity:
    nodeAffinity:
      requiredDuringSchedulingIgnoredDuringExecution:
        nodeSelectorTerms:
          - matchExpressions:
              - key: kubernetes.io/os
                operator: In
                values: [linux]
              - key: <break-glass-label>
                operator: DoesNotExist
```

**Recommended: reboot.** Keep node-agent off the node, record the state
(step 2 below), and reboot. Then delete this node's
`SandboxPolicyNodeStatus` objects (step 6) and verify after the reboot:

- `cat /proc/sys/kernel/random/boot_id` differs from the value recorded in
  step 2;
- there is no `fence-*` entry under `/sys/fs/bpf/kubescape` (the directory
  itself may be gone);
- `bpftool prog show` lists no `fence_exec`, `fence_exit`,
  `fence_selfexec` or `fence_reg` program;
- `/sys/fs/bpf/kubescape-sandbox` and the `sbx1_*` pins are gone.

Do not check the object IDs recorded in step 2 after a reboot. BPF IDs
restart with every boot and can belong to unrelated objects, so an ID that
resolves proves nothing, and neither does one that does not. The ID checks
of step 7 apply only to the no-reboot path below.

**Alternative when a reboot is impossible.** Paths are on the host. The
designated build's graph is `/sys/fs/bpf/kubescape/fence-v3-enrolled-v1`; the
legacy `Open` uses `/sys/fs/bpf/kubescape/fence-v3`.

1. Keep node-agent off the node, and check that no agent process is left.
   Retiring under a live agent does not change its status: the agent keeps
   reporting what it reported before.
2. Record the state: `cat /proc/sys/kernel/random/boot_id`,
   `ls -la /sys/fs/bpf/kubescape/`, `bpftool -j prog show`,
   `bpftool -j link show`, and
   `bpftool map dump pinned <dir>/map_fence_state`, likewise for
   `map_fence_owner` and `map_fence_counts`. The event ring buffer
   (`map_fence_events`) cannot be dumped. Its unread events are lost.
   Also record the object IDs for step 7, **per graph directory**: step 5
   removes every `fence-*` directory, and afterwards its objects can be
   found only by these IDs. For each `fence-*` directory `<dir>` under
   `/sys/fs/bpf/kubescape`, run `bpftool -j link show pinned
   <dir>/link_<name>` for each `link_*` pin (link ID and program ID) and
   `bpftool -j map show pinned <dir>/map_<name>` for each `map_*` pin, and
   keep the IDs grouped by `<dir>`, including that directory's
   `map_fence_state` ID. Do the same for every pin under
   `/sys/fs/bpf/kubescape-sandbox` and every `/sys/fs/bpf/sbx1_*` pin.
3. For each graph directory that has a `map_fence_state` pin, retire it:
   `bpftool map update pinned <dir>/map_fence_state key hex 00 00 00 00 value hex ff ff ff ff ff ff ff ff`.
   Read it back with
   `bpftool map lookup pinned <dir>/map_fence_state key hex 00 00 00 00`.
   This works even while a stray process holds link descriptors. If it
   fails for a directory, note it: step 7 has a fallback by ID.
4. Check that a formerly denied exec in a Strict pod now succeeds.
5. `rm -r` **every** `fence-*` entry, including `*_tmp`, older versions, and
   any whose retirement failed. Keep the parent `/sys/fs/bpf/kubescape`.
   Also remove this boot's record,
   `/run/kubescape/fence-enrollment-v1/enrollment-<boot_id>.json`: a record
   without a graph makes the next provisioning refuse (`stale-record`).
6. Remove node-agent's section sets (see node-agent's document), and delete
   this node's `SandboxPolicyNodeStatus` objects. Their last report can say
   that the fence is armed.
7. Verify that nothing is attached. This step belongs to the no-reboot
   path only (same boot as step 2). The decisive check uses the IDs from
   step 2: `bpftool link show id <N>` must fail with "No such file or
   directory" for every recorded link ID, and so must `bpftool prog show id`
   and `bpftool map show id` for the recorded program and map IDs (maps can
   take a few seconds to be freed). Also check that there is no `fence_exec`,
   `fence_exit`, `fence_selfexec` or `fence_reg` program in
   `bpftool prog show`, and no `fence-*` entry.

   - **A recorded link ID still resolves.** Some process still holds a link
     descriptor, so that graph is still attached. Find the holder: each open
     BPF descriptor has a `link_id:`, `prog_id:` or `map_id:` line in
     `/proc/<pid>/fdinfo/<fd>`, so
     `grep -l '^link_id:[[:space:]]*<N>$' /proc/[0-9]*/fdinfo/*` names the
     process and descriptor. Stop that process. If that finds nothing, look
     further before acting: run the same `grep` over
     `/proc/[0-9]*/task/[0-9]*/fdinfo/*` (a thread can have its own
     descriptor table), and list every bpffs mount with
     `grep -h ' - bpf ' /proc/[0-9]*/mountinfo | sort -u`. A bpffs instance
     other than the host's `/sys/fs/bpf` can hold its own pin of the link;
     look for it under that mount from inside the owning process's mount
     namespace, for example `nsenter -t <pid> -m ls -lan <mount point>`.
     Some references show up in no `/proc` listing at all: a descriptor in
     flight in a unix socket message (`SCM_RIGHTS`) or a file registered
     with io_uring. If you still find no holder, reboot (the recommended
     path above): a reboot drops every reference. The `pids` field of
     `bpftool link show` can help too, but bpftool fills it only when it can
     load its own iterator program and silently leaves it out otherwise, so
     a missing `pids` field proves nothing. If the graph was retired in
     step 3, execs stay allowed meanwhile. If it was not, retire it by ID
     first (next item), then stop the holder.
   - **The graph was not retired** (step 3 failed, or its `map_fence_state`
     pin was missing) and a link ID of it still resolves. Its pins are gone,
     so its state map can now be reached only by the `map_fence_state` ID
     recorded for that directory in step 2. If that pin was already missing
     in step 2, no such ID was recorded: take it from the graph's own
     program instead. `bpftool -j prog show id <P>`, with the `fence_exec`
     program ID recorded for that directory, lists the program's `map_ids`;
     exactly one of them must be named `fence_state`, with the shape checked
     below. If no program ID was recorded, or not exactly one such map is
     listed, do not guess an ID (another graph's or an unrelated map can
     match by name): reboot. While a link of the same graph still resolves,
     that ID still names the same map: an ID is reused only after its object
     is freed. Check it first:
     `bpftool -j map show id <M>` must show name `fence_state`, type
     `array`, 4-byte key, 8-byte value, one entry. Then retire it with the
     same bytes `Lift` writes (key `uint32` 0, value `2^64-1`):
     `bpftool map update id <M> key hex 00 00 00 00 value hex ff ff ff ff ff ff ff ff`,
     and read it back with `bpftool map lookup id <M> key hex 00 00 00 00`.
     The same LSM permissions as in step 3 apply.
   - **Only a map ID still resolves.** Every recorded link and program ID
     of that graph fails with "No such file or directory", but a map ID
     still resolves. This is a false alarm for enforcement: the verdict
     comes only from the attached `fence_exec` program, and a map with no
     attached program denies nothing. Some unrelated process, for example a
     monitoring agent that opens BPF maps by ID, holds a map descriptor.
     Identify it with `grep -l '^map_id:[[:space:]]*<M>$' /proc/[0-9]*/fdinfo/*`
     and look at that process (`/proc/<pid>/cmdline`) before doing
     anything. Do not kill processes blindly. The map is freed when that
     descriptor is closed. If no descriptor matches, use the same thread and
     bpffs-mount checks as for a link above; the leftover map still denies
     nothing, so a later reboot is enough.

**Re-enabling.** The designated start never creates pins. It refuses while
the graph is absent, retired, from another boot, without a record for this
boot, or while any other `fence-*` entry is left over. Enforcement returns
when node-local provisioning (see "Node-local provisioning") creates and
records a pristine graph for the current boot and node-agent is restarted:

- after a reboot, the next node-agent start provisions;
- after manual removal of every `fence-*` entry **and** this boot's record
  (step 5), the next node-agent start provisions;
- a retired tombstone left by `Lift`, the owner path or step 3 is removed by
  the provisioner only when its caller passes `ReclaimRetired`; it dumps the
  counters first. Without that, reboot or remove it by hand;
- a leftover pending set or record-less graph is removed only with the proof
  that it never registered; otherwise reboot.

A provisioned graph does not lift the decision of a running agent that
already refused: it must restart to adopt the graph.

**What is lost.** All restart protection on the node, and the pinned
counters and events, so dump the counters first (step 2). No status may
claim restart protection for the node afterwards. The procedure writes no
log of its own. Record who did it, when, why, on which node and boot, and
attach the outputs of steps 2 and 7.

## V3 accounting provenance

V3 keeps the 8,256-byte pod snapshot and 64-byte child slots, but assigns
one formerly reserved header word to the fallback accounting incarnation
(offset 32) and one child word to its accounting incarnation (offset 48).
All remaining reserved words stay zero. The new pin format, path, BTF
field schema, and exact object digest are incompatible with v2. There is
no automatic migration, pin replacement, or change to the native product ELF.

Registration and ordinary census publication preserve inherited provenance;
refencing clears native readiness but keeps its accounting epoch. A fresh
exact Move updates only that child. Thus same-owner reconciliation is
distinguished from successor recovery even while the child is unbound.
Authorized Off and inactive-scope publication clear the corresponding epoch.
Cumulative counters are not reset.

After a complete authoritative census and policy snapshot, with no
ambiguous identities and all retained managed children freshly handed over
or authoritatively removed, the caller may invoke
`AcknowledgePodAccounting`. Serialize the proof with native mutations and
use its returned PodRef. The API verifies the current exact revision and
all retained managed child handovers before acknowledging fallback
accounting. Neither registration, a partial census, nor one child's Move
acknowledges other children or the fallback. An empty child list alone is
not caller authority. This API changes telemetry only: unknown descendants
still have no native readiness and retain the same fallback verdict.

Accounting fields never authorize an exec or establish protection.
Missing/incoherent attribution is reported as lost/unattributed observation,
not an invented normal/outage count; malformed classification still fails
closed. Loss counters count observation/attribution failures and need not
equal distinct execs. Userspace refuses malformed or future provenance
without rewriting it. While fenced, the retained last issued incarnation
still bounds attribution; a missing, zero, retired, or future epoch does
not earn a normal or outage verdict count.

## Build and qualification

The objects are `bpf/fence_amd64.elf` and `bpf/fence_arm64.elf`; each
`GOARCH` embeds its own. Regenerate one with
`FENCE_ARCH=<amd64|arm64> bash bpf/build.sh bpf/fence_<arch>.elf` (or
`go generate .` for the host's architecture) using the repository-pinned gadget-builder
image from `Makefile` (`clang`, libbpf headers and `llvm-strip`; see
`bpf/build.sh`). Build qualification payloads with that same toolchain and
verify the baseline fence object matches the embedded object byte for byte
before running the oracle. `CLANG` and `LLVM_STRIP` overrides remain available,
but changing the toolchain requires regenerating and qualifying the resulting
exact object; a previous object's qualification does not transfer.
The build is separate from, and does not rotate, the product object's pins.
Any other architecture is refused (`ErrUnsupportedNode`). On arm64 the fourth
`prctl` argument is read from the C ABI register (`x3`); x86-64 reads `r10`.
Unlike an x86 ia32 entry (which zeroes `r10`), an AArch32 compat task could
reach the arm64 register path with syscall 167, but registration still needs
the current nonce. The arm64 object is qualified on AL2023 6.12 and 6.18 (BPF
LSM trampolines need 6.0 or newer).

Load ordering on arm64. `fence_reg` publishes the owner (`fence_owner`) and
then CASes `fence_state`, so the writer is ordered. Readers load the state and
then look the owner up; x86 (TSO) keeps those loads in order, but on arm64 the
owner load may be satisfied first and pair a new incarnation with the previous
owner. Two readers do this:

- `arm_owner` (on exit, self-exec and every exec check): an unordered pair would take the
  inconsistent-owner branch and clear a fresh registration, so node-agent would
  hold an attested fence while the kernel denies every Strict exec as an
  outage until the next registration.
- `fence_exec`: an unordered pair would count an exec as unattributed (a
  transient deny or miscount during registration).

On arm64 each reader, when the owner disagrees with the state, re-reads the
state with a fully ordered atomic (`__sync_fetch_and_or(state, 0)`: BPF_FETCH,
which the arm64 JIT emits as `ldsetal`; BPF has no load-acquire before ~6.15)
and looks the owner up after it, then decides. A state written by
`fence_reg`'s CAS then comes with its owner. The agreeing path, every steady
state exec, costs nothing. The macros (`FENCE_OWNER_REREAD`,
`FENCE_ORDERED_LABEL`, `FENCE_EXEC_REREAD` in `bpf/fence.h`) expand to nothing
on x86 and sit on `fence.bpf.c` lines that hold no x86 code: BTF line info
records each code line's number and text, so an added line would change the
amd64 object's bytes although its code is the same. An arm64-only change must
not add, remove or edit an x86 code line; CI's byte comparison catches it.
CI rebuilds both objects in the pinned builder and requires them to match the
committed bytes. `qualification/build.sh` honors `FENCE_ARCH` and cross-compiles
the static probe for a foreign-architecture guest. Give the oracle guest more
than one vCPU: on a single vCPU the probes cannot run during a mixed-mode
transition, so the baseline fails `mixed-mode` transition coverage.

The enrolled-graph and retirement code (`internal/fenceretire`, the
`enrolled_*`, `node_provision_*` and `selector_*` files and the `cmd/fence-*`
commands) builds only with Go 1.27 or newer and the `fence_retirement_helper`
tag (plus `fence_retirement_provisioner` or `fence_selector_publisher` where
noted; `cmd/fence-provision` needs `fence_retirement_provisioner`). The
repository's CI builds with Go 1.26 and no tags, so it does not build or test
that code; run `go test -tags fence_retirement_helper ./gadgets/enforce_exec/restartfence/...`
(and the other tag sets) with Go 1.27 or newer. The node-provisioning kernel
tests load and attach the real fence below a private bpffs directory; they run
only with `IG_RESTARTFENCE_KERNEL_TEST=1` as root on a BPF LSM host, for
example
`go test -exec "sudo env IG_RESTARTFENCE_KERNEL_TEST=1" -tags fence_retirement_helper,fence_retirement_provisioner -run Kernel ./gadgets/enforce_exec/restartfence/`.

The VM oracle under `qualification/` uses an independently selective
fixture backend, not the actual node-agent. It does not qualify product
integration, Helm publication, NRI start-gate hooks, or cloud behavior.

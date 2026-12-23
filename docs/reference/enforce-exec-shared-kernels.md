---
title: enforce_exec shared engine kernels
sidebar_position: 910
description: >
  How the experimental enforce_exec shared engine admits a kernel, and what
  that admission does and does not prove.
---

The experimental `enforce_exec` shared engine (the product shared node) is
one CO-RE object per profile and architecture for every kernel. It admits
every amd64 and arm64 kernel the same way, on probes run at agent start and while the agent runs, and
refuses any other kernel at agent start with a reported reason
(`ErrSharedNativeUnavailable`).

Admission checks (`fullruntime.SharedProductKernel`, exported for other
sections as `AdmitKernel`):

- architecture amd64 or arm64 (arm64: product-load GREEN on AWS Graviton,
  AL2023 6.12 and 6.18), with the product object of that architecture;
- on arm64, a release of 6.0 or newer (check `min-release`): arm64 BPF
  trampolines, which BPF LSM needs, start at 6.0, so an older arm64 kernel
  with `lsm=bpf` is refused here instead of failing at load;
- a readable identity: the vmlinux BTF sha256 (lowercase hex), a non-empty
  release and a lowercase-hex GNU build-id from `/sys/kernel/notes`. The
  identity is reported for status and logs; it is never matched against a
  list;
- `bpf` in the active LSM list;
- `kernel.ftrace_enabled=1` and no livepatch (`TAINT_LIVEPATCH` clear). Both
  are re-read at every readiness check (`CheckKernelRuntime`). Other taints,
  such as out-of-tree or unsigned modules, are allowed;
- in the kernel BTF, `bool proc_ns_file(const struct file *)` and every
  kfunc the product object calls (check `trace-target`, exec product only;
  the refusal names each missing kfunc). On mainline the last of these
  kfuncs (`bpf_path_d_path`, `bpf_get_task_exe_file`, `bpf_put_file`) are
  in 6.12, so an older kernel is refused here instead of failing at load, on
  either architecture. A kernel with these kfuncs can still lack a verifier
  feature the object needs (a backport, for example); its load fails and
  the node does not start.

At start and while it runs, the node also proves:

- the object's own load checks every type, field, kfunc and attach target
  it uses (CO-RE relocation and the verifier);
- `FMODE_BACKING` and the overlay layout are probed live; a failed
  `FMODE_BACKING` probe refuses (image-origin facts are unavailable and the
  node is Degraded);
- a startup canary proves every attached program runs;
- a live witness latches NotReady when an exec or fork reaches its
  tracepoint without its LSM hook's mark, or when ftrace goes off.

What is not proved: hook ordering and verdict semantics across the exec
paths on a given kernel. There is no startup self-test of exec verdicts: a
test binding would hold one of the node's two route slots. The manual product-load run
(`gadgets/enforce_exec/test/product-load`) checks Strict and Audit verdicts on
a chosen machine.

The root barrier (`gadgets/common/root_barrier.h`, wired into the product
objects) adds a start check of its own: `rootbarrier.Verify` checks each
barrier hook's signature and live link, then runs a self-test that sees
real `chroot`, `mount` and namespace operations denied, before the startup
canary. A failure leaves the node NotReady. It adds preconditions:
the agent needs `CAP_SYS_ADMIN` and `CAP_SYS_CHROOT`; the kernel needs
the `userns_create` LSM hook (Linux 6.1 and later) and user namespaces
enabled (`user.max_user_namespaces` > 0). The admission checks
above probe neither: without the hook the barrier program cannot attach and
the node does not start (the load error is not `ErrSharedNativeUnavailable`);
without user namespaces the self-test fails and the node is NotReady. The fullruntime README, "Root barrier", has
the details.

The product objects can be rebuilt from the repository:
`make enforce-exec-product-objects` rebuilds them in a pinned Debian trixie
container with the pinned toolchain (Debian `clang-21` `1:21.1.8-3~bpo13+2`,
`libbpf-dev` `1:1.5.0-3`, from one snapshot.debian.org timestamp), twice,
and requires identical bytes; a CI job runs the same scripts. The
build compiles at fixed neutral paths (`/src/...`), so the objects are
byte-identical from any checkout and carry no build-host path.
`make enforce-exec-product-images` also packages the objects into the
product gadget images (one image per profile, an index over one manifest
per architecture), also twice, and writes their object, manifest and
index digests to `product-images.json`. No digest is kept in the
repository. The images are not published to a registry: the node-agent
image build rebuilds them into its `tracers.tar` and records their manifest
digests in the agent binary, which checks the manifest of its architecture
at start and passes the object digest of that manifest to IG.

Limits every host must plan for (details in the README sections "Geometry
limits", "Host contract" and "Accepted residuals: root anchor and mounts"):

- at most 64 possible CPUs per host (hard limit): on a host with more (for
  example a 96- or 192-vCPU instance) the shared node is not started and the
  refusal is reported as `ErrSharedNativeUnavailable` (fail closed), so
  there is no shared enforcement on it;
- at most 2 enforced containers per node, and a fixed TASK quota per
  container (128 in the `g19pkg128` object node-agent uses). Threads count
  against it. A third binding is refused with `ErrSharedBindingCapacity`;
  TASK exhaustion is reported only node-wide, through the fail-closed rate
  witness;
- bind and publish before the container's init forks or execs; a Strict
  adoption refusal must fail the container start or report the binding
  unprotected (NotReady). A refused binding gives its slot back once its
  route is released (Audit at once, Strict when its cgroup is empty), also
  before the host removes it, and also on a slot an earlier binding used
  (#51). A release that cannot finish is never silent: after 30 attempts of
  one step (`withdraw` or `recycle`), the slot is reported
  `AdoptionReleaseStuck` (step, code, error) and the node is Degraded until
  the release completes;
- withdrawal (including `Remove` of a published binding) is terminal for that
  cgroup on the node, and the Audit/Strict mode cannot change on a running
  container: both need a new container. On a live node, removing a binding
  before its first publication frees its route slot without withdrawing the
  cgroup, except after an unknown or unreadable first-publish outcome (the
  slot stays latched or faulted), after a pre-commit `AdoptionRefusedIdentity`
  refusal (withdrawn with no poller, slot held until teardown), or when
  closing its pins fails (its `n.scopes` entry stays retained and still counts
  toward binding capacity until node teardown; a concurrent `Bind` can also
  briefly observe `ErrSharedBindingCapacity` while pins close); non-live nodes
  keep their physical scopes until teardown;
- Strict needs the agent in the host pid and time namespaces;
- a pod outside the host user namespace (`hostUsers: false`) is refused at
  adoption with `AdoptionUserNamespaceNotHost`, in Strict and in Audit.
  This changes earlier behaviour: such pods were adopted before. Audit
  refuses them too because inside its own user namespace a pod can mount
  and `pivot_root`, so its Audit facts would be unreliable;
- a container whose init changes its root (`chroot`) before adoption is
  refused with `AdoptionRootNotNamespaceRoot` (Strict and Audit);
- after adoption, a Strict binding's `chroot` is refused. An Audit workload
  holding `CAP_SYS_CHROOT` can still `chroot` and make its path facts
  unreliable: this is reported only, per binding (`RootMismatches`, once
  `RootAnchored`) and in the verdict events (`uncertain 1`; `uncertain_deny
  1` when a deny could not be decided because of an unknown fact, see the
  README section "Verdict events"), never blocked;
- the root and user namespace rules are measured with runc using
  `pivot_root` on Debian 13 (6.12) and Ubuntu 26.04 (7.0). crun, runc with
  `no_pivot` (`MS_MOVE` then `chroot`), AL2023 and Bottlerocket are not
  measured yet: a root layout the rule does not expect refuses the
  container's adoption; it is never adopted on a wrong root. Kata
  (VM-isolated containers) is out of scope;
- a mount over a path inside the container's root after adoption is not
  prevented (accepted residual; it needs `CAP_SYS_ADMIN` in the container).

After `kernel.ftrace_enabled` was set to 0, even briefly, the node can stay
Degraded (NotReady, "shared candidate credit at exit degraded", `stale=N`)
until the agent restarts: the `lsm/task_free` trampolines missed frees while
ftrace was off, and a later exit at a reused task address counts a stale
tombstone (`REAL_OWNER_EXIT_STALE`; `exit_credit.go`, `sharedLiveExitCredit.check`
in `shared_host.go`). This is expected and fail closed; recovery is to restart
the node-agent. `StopNode` reports the same error after a complete teardown.

The full statement, the operational limits (including that an agent crash
leaves enforcement off until the agent restarts, and the unproven
configurations) and the future approaches are in the
[shared engine README](https://github.com/kubescape/inspektor-gadget/blob/main/gadgets/enforce_exec/fullruntime/README.md#shared-engine-supported-kernels).

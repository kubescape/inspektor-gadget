# Experimental full exec image fixture

Run **only in a disposable BPF-LSM-enabled VM**. This test attaches the actual
sleepable image program, but binds only a newly created cgroup. It does not prove
native OCI lifecycle integration, persistent role state, image origin, filesystem
classification, or arbitrary shared descriptor-table stdin classification.

```
IG_FULL_EXEC_KERNEL_TEST=1 \
IG_FULL_EXEC_BPF_SOURCE=/source/full/program.bpf.c \
IG_FULL_POLICY_INCLUDE=/source/fullpolicy/bpf \
IG_EXEC_INCLUDE=/source/include \
./sandbox-full-exec-kernel.test -test.run '^TestFullExecKernel$' -test.v -test.timeout=5m
```

Requires clang, bpftool, libbpf headers, cgroup v2 and a kernel exposing the
sleepable `bpf_copy_from_user_mm_str` kfunc plus task/file/path kfuncs. An older
kernel is an unsupported candidate, not grounds for falling back to syscall
argument snapshots or path-only enforcement. The fixture prints full verifier
logs on rejection.

Assertions include predicate positive and negative controls, audit nonblocking,
multiple-policy default deny-wins, unbound controls, immutable-map rejection,
and per-exec scratch cleanup. A deny caused by an observation/evaluator fault is
**not** counted as predicate success: the sticky fault map must remain zero.
The current artifact advertises only the subset proved by the attached-image tests.

## Restricted stdin capability

The integrated reader classifies post-exec FD0 only on x86 when the current task
is the sole owner of its descriptor table. Anonymous pipes and named FIFOs are
pipes; a CLOEXEC FD0 does not survive exec and is classified as not a pipe.
Shared tables, unsupported architectures, and failed reads are unknown, not
false. If another condition is known false, the rule cannot match, even with
an unknown stdin observation. If no condition is known false and the rule
still needs the observation, Strict fails closed, sets the sticky full fault
map and causes native readiness to become NotReady while retaining installed
enforcement. This can disrupt helpers using shared descriptor tables.

The combined fixture includes pipe, regular-file and negated-pipe controls.
CLOEXEC, named FIFO and shared-table/race cases are separately exercised by the
standalone stdin kernel proof; that proof does not replace combined-image proof.
The image metadata advertises `stdin` explicitly. The current artifact advertises `path,uid,argv,actor-path,ancestor,stdin,image`; roles and filesystem
classification remain unsupported. Image predicates require a trusted-owner
attestation of the image origins; capability alone cannot make an incomplete owner Ready.

## Native OCI ownership proof (removed)

The native OCI ownership tests (`TestFullExecRuntime`,
`TestFullExecRuntimeImage`) loaded this gadget through the former path-only
engine's runtime operator and were removed with it. This gadget has no Go
loader; the remaining tests load its object directly. The image-origin types
(`fullruntime.ImageOriginSnapshot`, `fullruntime.ValidateImageOriginSnapshot`)
are a trusted-owner attestation, never policy input.

## Recorded isolated proof (2026-10-26)

Kernel: `7.3.0-sandbox-exec+`, x86_64. Combined attached-image tests passed all
23 cases. `TestFullExecRuntimeImage` (since removed) passed in 2.23s, including
missing/incomplete index rollback, frozen maps, replacement, withdrawal and fault readiness.
Independent overlay proof covered metacopy on/off and controlled copy-up races.
These are bounded kernel/matrix proofs, not arbitrary-kernel support or completed
node-agent owner integration. Logs/artifacts were retained under
`/tmp/sandbox-policy-cloud` by the isolated VM proof owner.

SHA-256 evidence identifiers:

| Artifact | SHA-256 |
| --- | --- |
| `full-nativeimage-fixture/source.tgz` (also combined source) | `28d1575bc2bb7f6d6fc4a6334cb8ba96dc99b2220e06a1033ec1880eb8e2f589` |
| `full-nativeimage-fixture/sandbox-full-exec-kernel.test` | `9c1ae73bbbf9c17b2a3bfe1ebd66864116f52cdd06cee6aad9dd9f6e5af3e744` |
| `full-imagecombined-fixture/sandbox-full-exec-kernel.test` | `d1fc495e3765a52bd2e807963c922ab34a061dd7f83d30ac9f2030ed4f90d966` |
| `full-nativeimage-custom.log` | `065b3969d564e345458ebd40da1f4b056db3e175a768127dbf519617ba2499d9` |
| `full-imagecombined-custom.log` | `6864d8e4a16513320a897585c73d78c5c963d6dbda597f1f2af14c67469b49ae` |
| `image-custom-metacopy.log` | `2f49c2d89961c2f17db8999a736ff9ee8a820972cb1db2103413cd18c58d9a69` |

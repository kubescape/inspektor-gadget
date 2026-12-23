# Root anchor kernel tests

The helper and image for
`gadgets/enforce_exec/fullruntime/shared_product_anchor_root_attached_test.go`.
The tests bind docker containers (default capabilities, default seccomp
profile) through the product node and check the root rule and the user
namespace rule at the adoption finish, the root barrier after adoption
(Strict) and the per-binding root mismatch report (Audit). Their case list
(K2-K13) is in the test file's header.

| File | Role |
|---|---|
| `k.c` | The helper: one probe per subcommand (`toggle`, `chroot_exec`, `pivot`, `unshare`, `mount_tmpfs`, `setns_mnt`, `clone_newns`, `prctl_exe`, `userns_sleep`, `sig_unshare`, `hops`, `sleep`, `forks`, `execs`, `zombies`, `holds`; i386 build: `chroot32`, `chroot32_exec`, `unshare32`). Each probe prints `RES <name> <errno>` (0: the call succeeded) |
| `Dockerfile` | The image: static busybox at `/bin/busybox` with its applets, the helper at `/h/k`, its i386 build at `/h/k32` |

## Build the image

On amd64 with Docker:

```sh
make enforce-exec-anchor-root-image   # tags enforce-exec-anchor-root:latest
```

The build starts from the pinned Debian image of the product object build
(`ENFORCE_EXEC_PRODUCT_IMAGE`). `ENFORCE_EXEC_ANCHOR_ROOT_IMAGE` changes the
tag. On a test machine without the repository, copy this directory and run
`docker build -t enforce-exec-anchor-root:latest .` there, or
`docker save` the image on the workstation and `docker load` it.

## Run the tests

The tests need a disposable amd64 machine (for example a DigitalOcean
droplet) with the product kernel requirements (BTF, `bpf` in the active LSM
list, `kernel.ftrace_enabled=1`, cgroup v2, bpffs), root, and Docker with
runc. They load BPF LSM programs and start and remove containers.

1. On the workstation, build the product bundle as the product object-load
   run does (`../product-load/README.md`):

   ```sh
   gadgets/enforce_exec/test/product-load/host.sh build /path/run-1
   ```

   `/path/run-1/bundle` then holds the OCI layout (`layout/`, images
   `local/shared-product:pkg<N>`) and the test binary
   (`bin/fullruntime.test`, the product build, which contains these tests),
   the objects (`objects/`) and their recorded sha256 (`objects.tsv`).

2. Copy the bundle and the image to the machine, then as root:

   ```sh
   export IG_SHARED_PRODUCT_LAYOUT=$PWD/bundle/layout
   export IG_SHARED_PRODUCT_IMAGE=local/shared-product:pkg128
   export IG_SHARED_PRODUCT_OBJECT=$PWD/bundle/objects/g19pkg128.bpf.o
   export IG_SHARED_PRODUCT_OBJECT_SHA256=$(awk '$1 == "g19pkg128" { print $2 }' bundle/objects.tsv)
   export IG_SHARED_PRODUCT_PROFILE=128
   export IG_ANCHOR_ROOT_IMAGE=enforce-exec-anchor-root:latest
   export IG_ANCHOR_ROOT_HOST_HELPER=/h/k    # optional: K2 mount stack depths
   export IG_ANCHOR_ROOT_BINDS=500           # K2 binds per class (default 500)
   bundle/bin/fullruntime.test -test.v -test.count=1 -test.timeout=110m \
     -test.run '^TestAnchorRoot(UserNS|Post|Race)Attached$'
   ```

   Remove leftover containers between runs (`docker ps -aq | xargs -r
   docker rm -f`). Without `IG_ANCHOR_ROOT_IMAGE` (or the product
   variables) the tests skip.

Measured so far: runc with `pivot_root` on Debian 13 (6.12) and Ubuntu
26.04 (7.0). crun, runc with `no_pivot`, AL2023 and Bottlerocket are not
measured yet.

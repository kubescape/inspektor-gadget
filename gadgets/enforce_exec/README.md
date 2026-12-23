# enforce_exec

Container execution enforcement with BPF LSM. The engine is the shared CO-RE
exec enforcement engine: one node-wide engine, started with
`fullruntime.StartNode` by an embedding owner (for example node-agent). There is
no `ig` command for it.

| Directory | Contents |
|---|---|
| [`fullruntime/`](fullruntime/README.md) | The shared engine: node lifecycle, bindings, product objects and images, supported kernels |
| `fullpolicy/` | The runtime-independent exec policy contract and its compiler |
| `full/` | BPF headers of the product objects, and the experimental full gadget (`enforce_exec_full`) with its kernel fixtures ([`full/test/kernel`](full/test/kernel/README.md)) |
| [`restartfence/`](restartfence/README.md) | The restart fence objects |
| [`test/product-load/`](test/product-load/README.md) | Product object load runs (CI and manual) |
| `test/` | Other kernel and diagnostic fixtures, each with its own README |

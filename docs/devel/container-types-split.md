# Container types without the container collection

`pkg/container-collection` holds the container collection: the Kubernetes,
ECS and runtime enrichment, the options, the pod informer. It also defines the
`Container` type that every gadget and every consumer of container events
handles. A program that only needs the type used to link in the whole
collection: the Kubernetes client (`k8s.io/client-go`), the API objects
(`k8s.io/api`), the ECS SDK, containerd and gRPC. On linux/amd64 that is 1212
packages.

This fork splits the types into light packages. Every name stays available at
its old path through type aliases, so existing importers compile and behave
the same.

## Packages

| Package | Holds | Imports |
|---|---|---|
| `pkg/container-collection/containertypes` | `Container`, `RuntimeMetadata`, `K8sMetadata`, `EcsMetadata`, the selectors, `ContainerSelectorMatches`, `ContainerResolver`, `GetColumns`, the pubsub (`GadgetPubSub`, `PubSubEvent`, `EventType`, `FuncNotify`) | apimachinery `metav1`, `pkg/types`, `pkg/columns` (275 packages) |
| `pkg/container-collection/internal/containerdef` | The definitions behind `containertypes`, and the accessor functions the collection uses | as above |
| `pkg/operators/common/slimtypes` | `SlimPod`, `SlimService`, `SlimNode` and their parts | apimachinery `metav1` (268 packages) |
| `pkg/container-collection` | The collection; aliases for every name of `containertypes` | unchanged |
| `pkg/operators/common` | The k8s inventory cache, `NewSlimPod`, `NewSlimService`; aliases for the `Slim*` types | unchanged |

A program that only handles containers or the inventory objects imports
`containertypes` or `slimtypes` instead of the heavy packages. The Lambda
runtime-detection agent of kubescape's private node agent does so for its rule
adapters.

## Why the definitions are in an internal package

`Container` has fields only the collection may write:

- `settledAtDiscovery`, which must only be set by the `initialContainers` drain
  of `ContainerCollection.Initialize` (see its field doc);
- the mount and network namespace file descriptors and the deletion timestamp
  of the cached containers (`WithTracerCollection`);
- the cached owner reference, written by the owner reference enrichment.

These fields stay unexported. `containerdef` gives the collection functions to
reach them (`MarkSettledAtDiscovery`, `Close`, `SetMntNsFd`,
`SetOwnerReference` and so on). The package is internal, so only
`pkg/container-collection` and its subpackages can call them; the public
`containertypes` package re-exports the type and its methods, not these
functions.

## Owner reference lookup

`Container.GetOwnerReference` asks the Kubernetes API for the owner of the
container's pod when it is not cached. That lookup needs `client-go`, so it
stays in `pkg/container-collection` (`lookupOwnerReference`), which registers
it with `containerdef.SetOwnerReferenceLookup` in an `init`. Every program that
imports `pkg/container-collection` gets the same behavior as before. A program
that only links `containertypes` gets the cached owner reference, or an error
saying the lookup is unavailable.

## Outside Linux

The type packages compile on every platform. Closing the namespace file
descriptors of a container is Linux-only (`close_linux.go` in `containerdef`);
elsewhere `Close` does nothing. The owner reference lookup is registered on
Linux only (`ownerreference.go`), so on another platform
`Container.GetOwnerReference` returns the cached owner reference or the error
that the lookup is unavailable.

## Check

`TestTypesAreLight` in `pkg/container-collection` runs `go list -deps` on the
packages that define `Container`, `PubSubEvent`, `ContainerSelector` and
`SlimPod`, and on the two new packages. It fails if any of them imports the
Kubernetes client or API objects, the kubelet config, AWS, containerd, gRPC,
`pkg/container-utils`, `pkg/container-hook`, `pkg/k8sutil`, or the
collection or `pkg/operators/common` themselves.

## Upstream

This is a carry patch against inspektor-gadget. It changes no behavior and
keeps the public API, so it could be offered upstream; `settledAtDiscovery`
and the accessor for it are fork-only and would drop out of such a PR.

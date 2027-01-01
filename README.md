# sing-ebpf

A Linux and Android eBPF library for transparent TCP and UDP redirection.

sing-ebpf provides programs, generated objects, maps, capability selection,
attachment lifecycles, network resources and rollback. Consumers supply
listeners, final-action policy and connection handling. The library does not
interpret application configuration, DNS modes, address mappings, rule sets or
package names.

The project originated in an experimental sing-box inbound and is independently
maintained. It is not affiliated with or endorsed by SagerNet.

## Status

The API is in beta and may change before a stable release. Pin an exact module
version. Go bindings, native sources and embedded objects are one release unit;
do not mix artifacts from different revisions.

## Data planes

| Scope | Mechanism | Behavior |
| --- | --- | --- |
| Local | cgroup | Redirect socket operations through token addresses in a cgroup v2 subtree. |
| Local | socket assignment | Intercept packets on the default interface and deliver them without changing IP addresses or ports. |
| Shared | packet rewrite | Rewrite Ethernet-framed client packets and restore replies. |
| Shared | socket assignment | Deliver client packets to isolated transparent listeners without changing IP addresses or ports. |

Either scope can run alone. Local and shared choices are independent.
cgroup and packet rewrite prioritize compatibility. Socket assignment remains
experimental and requires a private network namespace and a netkit or veth
delivery link.

Kernel versions alone do not establish support. Feature probes, representative
object loads and real attachment results select the available implementation.
Optional fast paths retain compatible fallbacks.

## Build

For the sing-box testing line, pin the beta.9 release in the consuming module:

```sh
go get github.com/CHIZI-0618/sing-ebpf@v0.1.0-beta.9
```

Release tags follow `dev`. For stable backports, pin a revision of
[`main`](https://github.com/CHIZI-0618/sing-ebpf/tree/main) with dependencies
aligned to the stable sing-box line.

The sing-box development branch can pin a newer pseudo-version. Check its
[go.mod](https://github.com/CHIZI-0618/sing-box/blob/ebpf-inbound/go.mod)
when reproducing a report. Build for Linux or Android with `with_ebpf`.
To test this checkout on Linux:

```sh
go test -tags with_ebpf ./...
```

Normal builds use checked-in little- and big-endian objects. They do not require
cgo, an Android NDK, clang, libbpf, bpftool or kernel BTF. Runtime privileges and
kernel configuration are described in [Platform requirements](docs/platforms.md).

For sing-box configuration and deployment, use the
[eBPF inbound documentation](https://github.com/CHIZI-0618/sing-box.sagernet.org/blob/main/content/docs/configuration/inbound/ebpf.mdx).

## Documentation

| Document | Contents |
| --- | --- |
| [Architecture](ARCHITECTURE.md) | Package boundaries, ownership, selection and maintenance contracts |
| [Decision model](DECISION_MODEL.md) | Final-action policy, precedence and supported updates |
| [Data paths](docs/data-paths.md) | cgroup, socket assignment, rewrite, self-bypass and multi-instance behavior |
| [Platform requirements](docs/platforms.md) | Linux, OpenWrt, root Android and kernel safety |
| [Diagnostics](docs/diagnostics.md) | Runtime evidence, map metadata and recovery measurements |
| [Developing](DEVELOPING.md) | Generation, ABI, compatibility tests and release checks |
| [sing-box integration](docs/integrations/sing-box.md) | Consumer ownership, UDP lifecycle and diagnostic encoding |
| [Checksum/offload verification](docs/checksum-offload.md) | Physical-NIC validation tool and report interpretation |
| [Optional kernel paths](docs/design/optional-kernel-paths.md) | Available options and mechanisms under evaluation |
| [UDP reclaim measurements](docs/design/udp-reclaim-measurements.md) | Observer costs, evidence and limitations |
| [Fragment interception proposal](docs/design/fragment-interception.md) | Unimplemented input-fragment coverage and acceptance criteria |

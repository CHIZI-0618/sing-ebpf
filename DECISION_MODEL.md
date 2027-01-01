# Decision model

sing-ebpf accepts final actions:

- `DecisionPass` leaves the operation untouched.
- `DecisionIntercept` redirects or assigns it to the consumer's listener.

The consumer interprets configuration and compiles application policy into
`ActionPolicy`. The library validates generic match/action inputs and compiles
them into the native map ABI. It does not interpret DNS modes, address mappings,
rule sets, private-address policy or package names.

## Policy inputs

The public types and `CompileActionPolicy` are exposed by `api.go`; their
values are defined in `internal/policy/model.go`. See `internal/core/decision.go` and
`internal/core/policy_compiler.go` for validation and compilation.

| Scope | Match primitives |
| --- | --- |
| Local | UID range, destination CIDR, protocol and destination port |
| Shared | Source CIDR, source MAC, destination CIDR, protocol and destination port |

Local source selectors and shared UID selectors are rejected. Protocol and
address-family enablement belong to backend configuration. A consumer must not
pass disabled-scope policy into an unrelated path.

`ActionScope.Default` is the unmatched UID/source action. Its zero value is
`DecisionPass`. Adding an intercept rule does not implicitly change the default.
For example, an allow-list consumer uses a pass default and explicit intercept
ranges; a deny-list consumer uses an intercept default and explicit pass ranges.

## Precedence

Path-specific protocol, address-family, fragment, service-traffic and safety
gates apply before policy. These include self-bypass and any local mark
exclusions. A force prefix cannot undo an earlier mark exclusion.

Within the eligible traffic:

1. Destination intercept prefixes force interception.
2. Priority port actions apply.
3. UID or shared source decisions apply.
4. Port actions with `AfterSelectors` apply.
5. Destination pass prefixes apply.
6. A TC port with `DropIfSelected` drops the remaining selected traffic
   before assignment or rewrite. It uses the existing protocol/port map.
   Local cgroup preparation rejects this option because a socket error
   would have different semantics from silent packet loss.

Matching UID pass ranges subtract from intercept ranges. Shared source CIDR and
MAC intercept matches are alternatives: a match in either dimension selects
the packet, but a matching pass decision in either dimension wins at the
selector stage. Destination interception and priority port actions precede that
stage.

Local and shared destination sets are independent and support multiple prefixes
per address family. Port 53 has no special meaning in native code.

For an enabled ICMP echo responder, `CIDRDecision.EchoReply` limits answers to
intercept destination prefixes carrying that flag. If none of a scope's
intercept prefixes for an address family carries it, all intercept prefixes
of that family are eligible. It is invalid on source or pass decisions.

For example, with a TC selected-port drop, an excluded source still passes.
A mandatory destination intercept wins over both. A normal destination pass
also prevents the drop. See `ExampleCompileActionPolicy` in
[the executable example](policy_example_test.go) for the input contract.

## Runtime updates

Static UID, source, port and force-intercept policy is supplied when preparing
a backend. Changing these inputs requires replacing the backend.

The destination-update methods replace only the destination **pass** set:

| Backend | Method |
| --- | --- |
| Cgroup | `UpdateDestinationDecisions` |
| Local socket assignment | `UpdateLocalDestinationDecisions` |
| Shared socket assignment | `UpdateSharedDestinationDecisions` |
| Shared packet rewrite | `UpdateDestinationDecisions` |

Supply the complete replacement set, including any static pass prefixes that
must remain. Intercept entries are rejected. An empty set clears the mutable
pass policy; it does not remove immutable force-intercept prefixes.

The library checks capacity and LPM-update safety and performs rollback on
failure. A failed internal rollback invalidates the backend and requires
rebuilding it. A consumer updating several backends owns the transaction across
those owners; one backend's successful update does not prove that the whole
consumer policy has been applied.

Topology/host-address reconciliation, listener registration and flow lifecycle
operations are separate mechanism APIs, not general policy mutation.
Process tracking likewise receives final UID actions rather than application
configuration.

## Ownership

| Concern | Consumer | sing-ebpf |
| --- | --- | --- |
| Configuration defaults and application meaning | Owns | Does not interpret |
| Translation to final match/action inputs | Owns | Validates inputs |
| Compilation into BPF map ABI | Supplies inputs | Owns |
| Programs, maps, attachment and kernel fallback | Uses lifecycle owners | Owns |
| Listeners, routing decisions and application sessions | Owns | Supplies mechanism operations |
| Map metadata and resource diagnostics | Presents results | Owns measurements and semantics |

See [Architecture](ARCHITECTURE.md) for lifecycle requirements and
[Data paths](docs/data-paths.md) for delivery behavior.

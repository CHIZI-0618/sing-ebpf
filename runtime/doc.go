//go:build with_ebpf && (linux || android)

// Package runtime owns network resources and maintenance scheduling for
// sing-ebpf backends. It provides TC socket-assignment and shared packet-rewrite
// runtimes, interface reconciliation, capability-selected attachments and
// delivery links, policy routing, health snapshots, and rollback.
//
// Consumers supply topology and application callbacks, construct listeners in
// the appropriate namespace, and retain any non-nil owner returned with an
// error until cleanup succeeds. A TCNamespace is caller-owned and must outlive
// the runtime and every socket created in it. Runtime snapshots expose values
// and resource identities, not raw kernel handles.
//
// Maintenance primitives share scheduling rules while retaining independent
// owners, cancellation, and cursors. Application session state and release-event
// readers remain with the consumer.
package runtime

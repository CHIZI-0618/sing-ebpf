//go:build with_ebpf && (linux || android)

// Package policy defines the application-neutral policy values accepted by
// sing-ebpf. It contains no kernel objects, map encodings, hooks, or
// sing-box-specific rule semantics.
package policy

import "net/netip"

// Decision is the only policy result understood by sing-ebpf. The caller
// supplies the final action for each rule.
type Decision uint8

const (
	DecisionPass Decision = iota
	DecisionIntercept
)

// Valid reports whether d is one of the supported data-plane actions.
func (d Decision) Valid() bool {
	return d == DecisionPass || d == DecisionIntercept
}

// CIDRDecision is a CIDR match with an already compiled final action.
type CIDRDecision struct {
	Prefix netip.Prefix
	Action Decision
	// EchoReply limits ICMP echo reply to the intercept destination prefixes
	// that set it. It is valid only on intercept destination decisions.
	EchoReply bool
}

// PortDecision is a protocol/port match with an already compiled final
// action. Protocol uses the IANA IP protocol number (6 for TCP, 17 for UDP).
type PortDecision struct {
	Protocol uint8
	Port     uint16
	Action   Decision
	// AfterSelectors applies this action after UID/source selection. Mandatory
	// destination interception retains precedence in either case.
	AfterSelectors bool
	// DropIfSelected discards an otherwise selected TC packet before delivery.
	// Requires DecisionIntercept without AfterSelectors. Source exclusions,
	// host addresses and destination pass prefixes still pass, and mandatory
	// destination interception still wins. Unsupported on local cgroup hooks.
	DropIfSelected bool
}

// UIDDecision is a UID range match with an already compiled final action.
type UIDDecision struct {
	Start  uint32
	End    uint32
	Action Decision
}

// UIDRange is an inclusive UID interval.
type UIDRange struct {
	Start uint32
	End   uint32
}

// MACAddress is a six-byte Ethernet address.
type MACAddress [6]byte

// MACDecision is a source MAC match with an already compiled final action.
type MACDecision struct {
	Address MACAddress
	Action  Decision
}

// ActionScope contains only match primitives and their final actions. It does
// not encode include/exclude, DNS, FakeIP, or rule-set semantics.
type ActionScope struct {
	// Default applies when no UID (local) or source CIDR/MAC (shared)
	// decision matches. Matching pass decisions take precedence over intercept
	// decisions; an intercept match in either source dimension selects a packet.
	// Destination interception and priority port actions precede this stage.
	Default         Decision
	UID             []UIDDecision
	SourceCIDR      []CIDRDecision
	SourceMAC       []MACDecision
	DestinationCIDR []CIDRDecision
	DestinationPort []PortDecision
}

// ActionPolicy is the policy input for the action-only API. The caller owns
// configuration semantics and supplies the final action for every rule.
type ActionPolicy struct {
	Local  ActionScope
	Shared ActionScope
}

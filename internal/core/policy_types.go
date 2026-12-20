//go:build with_ebpf && (linux || android)

package core

import policyModel "github.com/CHIZI-0618/sing-ebpf/internal/policy"

// Policy value types live in an application-neutral package. These aliases
// preserve the existing sing-ebpf API while core owns kernel map encodings.
type (
	Decision     = policyModel.Decision
	CIDRDecision = policyModel.CIDRDecision
	PortDecision = policyModel.PortDecision
	UIDDecision  = policyModel.UIDDecision
	UIDRange     = policyModel.UIDRange
	MACAddress   = policyModel.MACAddress
	MACDecision  = policyModel.MACDecision
	ActionScope  = policyModel.ActionScope
	ActionPolicy = policyModel.ActionPolicy
)

const (
	DecisionPass      = policyModel.DecisionPass
	DecisionIntercept = policyModel.DecisionIntercept
)

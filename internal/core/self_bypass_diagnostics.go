//go:build with_ebpf && (linux || android)

package core

func (b *SelfBypass) currentAttachmentBackend() string {
	if len(b.links) == 0 {
		return "none"
	}
	selected := ""
	for _, programLink := range b.links {
		if programLink == nil {
			continue
		}
		mode := cgroupProgramLinkMechanism(programLink)
		if selected == "" {
			selected = mode
		} else if selected != mode {
			return "mixed"
		}
	}
	if selected == "" {
		return "none"
	}
	return selected
}

// Diagnostics returns the actual ownership, metadata, cleanup and attachment
// paths selected after verifier/attach fallback. It performs no probing.
func (b *SelfBypass) Diagnostics() SelfBypassDiagnostics {
	if b == nil {
		return SelfBypassDiagnostics{
			Mode:              SelfBypassUserspace.String(),
			DecisionBackend:   selfBypassDecisionUserspace,
			ProducerBackend:   selfBypassProducerUserspace,
			VisibilityBackend: selfBypassVisibilityCookieHash,
			CleanupBackend:    selfBypassCleanupUserspace,
			ReclaimBackend:    selfBypassReclaimProcFD,
			AttachmentBackend: "none",
		}
	}
	b.access.RLock()
	defer b.access.RUnlock()
	result := SelfBypassDiagnostics{
		Mode:              SelfBypassMode(b.mode.Load()).String(),
		DecisionBackend:   b.decisionBackend,
		ProducerBackend:   b.producerBackend,
		VisibilityBackend: b.visibilityBackend,
		CleanupBackend:    b.cleanupBackend,
		ReclaimBackend:    b.reclaimBackend,
		AttachmentBackend: b.attachmentBackend,
		FallbackReason:    b.fallbackReason,
		FallbackAttempts:  append([]SelfBypassFallbackAttempt(nil), b.fallbackAttempts...),
		ReclaimAttempts:   b.reclaimAttempts.Load(),
		ReclaimedSockets:  b.reclaimedSockets.Load(),
		ReclaimFailures:   b.reclaimFailures.Load(),
		ReclaimLastAt:     b.reclaimLastAt.Load(),
		StorageWriteFails: b.storageWriteFails.Load(),
		CookieFallbacks:   b.cookieFallbacks.Load(),
	}
	if result.DecisionBackend == "" {
		result.DecisionBackend = selfBypassDecisionUserspace
	}
	if result.ProducerBackend == "" {
		result.ProducerBackend = selfBypassProducerUserspace
	}
	if result.VisibilityBackend == "" {
		result.VisibilityBackend = selfBypassVisibilityCookieHash
	}
	if result.CleanupBackend == "" {
		result.CleanupBackend = selfBypassCleanupUserspace
	}
	if result.ReclaimBackend == "" {
		result.ReclaimBackend = selfBypassReclaimProcFD
	}
	if result.AttachmentBackend == "" {
		result.AttachmentBackend = "none"
	}
	requested := b.requestedDecision
	if requested == "" {
		requested = "userspace_control"
	}
	verified := !b.closed && (lenOpenCgroupProgramLinks(b.links) > 0 || b.sockets != nil)
	stage := "map_ready"
	if b.mode.Load() == uint32(SelfBypassDirectTGID) {
		verified = b.directVerified && !b.closed
		stage = "object_load"
	}
	decision := selectedBackend(requested, result.DecisionBackend, stage, verified)
	if b.decisionProbe != "" {
		decision.Probed = b.decisionProbe
	}
	decision.FallbackReason = b.fallbackReason
	decision.FallbackAttempts = append([]SelfBypassFallbackAttempt(nil), b.fallbackAttempts...)
	visibilityRequested := "cookie_hash"
	if b.storagePreferred || b.storageRequested || b.storageActive {
		visibilityRequested = "sk_storage"
	}
	result.Selections = BackendSelections{
		"self_bypass":     decision,
		"self_visibility": selectedBackend(visibilityRequested, result.VisibilityBackend, stage, verified && (result.VisibilityBackend != "sk_storage" || b.storageActive)),
		"self_cleanup":    selectedBackend(result.CleanupBackend, result.CleanupBackend, stage, verified),
		"self_attachment": selectedBackend("bpf_link", result.AttachmentBackend, "attach", !b.closed && lenOpenCgroupProgramLinks(b.links) > 0),
	}
	attachment := result.Selections["self_attachment"]
	for _, programLink := range b.links {
		if legacy, ok := programLink.(*legacyCgroupProgramLink); ok && legacy.fallbackErr != nil {
			attachment.Reject("bpf_link", "attach", "bpf_link_unavailable", legacy.fallbackErr)
		}
	}
	result.Selections["self_attachment"] = attachment
	return result
}

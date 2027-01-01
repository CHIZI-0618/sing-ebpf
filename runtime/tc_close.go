//go:build with_ebpf && (linux || android)

package runtime

import (
	"io"
	"slices"

	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"
)

func (a *tcInterfaceAttachment) hasAttachedResources() bool {
	return a != nil && (a.localFilter != nil || a.sharedFilter != nil ||
		a.localICMPFilter != nil || a.sharedICMPFilter != nil ||
		a.localLink != nil || a.sharedLink != nil || a.localICMPLink != nil || a.sharedICMPLink != nil)
}

func (a *tcInterfaceAttachment) HasOwnedResources() bool {
	return a != nil && (a.hasAttachedResources() || a.lockOwned && a.lock != nil)
}

func (a *tcInterfaceAttachment) IsClosed() bool { return !a.HasOwnedResources() }

func (a *tcInterfaceAttachment) Close() error {
	if a == nil {
		return nil
	}
	a.closing = true
	closeErr := E.Errors(a.closeFilters(), a.closeLinks())
	if a.hasAttachedResources() {
		return closeErr
	}
	if a.lockOwned {
		if err := closeOwned(&a.lock); err != nil {
			return E.Errors(closeErr, err)
		}
	}
	a.lock = nil
	a.lockOwned = false
	a.attachmentType = ""
	return closeErr
}

func (a *tcInterfaceAttachment) closeFilters() error {
	if a == nil {
		return nil
	}
	detach := a.detachFilter
	if detach == nil {
		detach = detachTCFilter
	}
	return E.Errors(
		detachTCFilterOwnedWith(&a.sharedICMPFilter, detach),
		detachTCFilterOwnedWith(&a.sharedFilter, detach),
		detachTCFilterOwnedWith(&a.localICMPFilter, detach),
		detachTCFilterOwnedWith(&a.localFilter, detach),
	)
}

func (a *tcInterfaceAttachment) closeLinks() error {
	if a == nil {
		return nil
	}
	var closeErr error
	closeErr = E.Errors(closeErr, closeOwned(&a.sharedICMPLink))
	closeErr = E.Errors(closeErr, closeTCXRoleLink(a, false))
	closeErr = E.Errors(closeErr, closeOwned(&a.localICMPLink))
	closeErr = E.Errors(closeErr, closeTCXRoleLink(a, true))
	return closeErr
}

func detachTCFilterOwned(filter **netlink.BpfFilter) error {
	return detachTCFilterOwnedWith(filter, detachTCFilter)
}

func detachTCFilterOwnedWith(filter **netlink.BpfFilter, detach func(*netlink.BpfFilter) error) error {
	if filter == nil || *filter == nil {
		return nil
	}
	if err := detach(*filter); err != nil {
		return err
	}
	*filter = nil
	return nil
}

func closeOwned[T io.Closer](closer *T) error {
	if closer == nil || any(*closer) == nil {
		return nil
	}
	if err := (*closer).Close(); err != nil {
		return err
	}
	var zero T
	*closer = zero
	return nil
}

func closeTCXRoleLink(attachment *tcInterfaceAttachment, local bool) error {
	attached := attachment.sharedLink
	if local {
		attached = attachment.localLink
	}
	if attached == nil {
		return nil
	}
	if err := attached.Close(); err != nil {
		return err
	}
	if local {
		attachment.localLink = nil
	} else {
		attachment.sharedLink = nil
	}
	return nil
}

func openTCAttachments(attachments []*tcInterfaceAttachment) []*tcInterfaceAttachment {
	attachments = slices.DeleteFunc(attachments, (*tcInterfaceAttachment).IsClosed)
	if len(attachments) == 0 {
		return nil
	}
	return attachments
}

func (d *tcDataPlane) closeRetired() error {
	closeErr := closeTCInterfaceAttachments(d.retiredAttachments)
	d.retiredAttachments = openTCAttachments(d.retiredAttachments)
	for _, delivery := range d.retiredDeliveries {
		closeErr = E.Errors(closeErr, delivery.Close())
	}
	d.retiredDeliveries = slices.DeleteFunc(d.retiredDeliveries, (*tcDeliveryLink).IsClosed)
	return closeErr
}

func (d *tcDataPlane) IsClosed() bool {
	if d == nil {
		return true
	}
	d.access.Lock()
	defer d.access.Unlock()
	return d.backend == nil && len(d.attachments) == 0 && len(d.retiredAttachments) == 0 &&
		d.routing == nil && d.delivery == nil && len(d.retiredDeliveries) == 0
}

func (d *tcDataPlane) Close() error {
	if d == nil {
		return nil
	}
	d.access.Lock()
	defer d.access.Unlock()
	d.closing = true
	var closeErr error
	if d.backend != nil {
		closeErr = d.backend.Disable()
	}
	closeErr = E.Errors(closeErr, closeTCInterfaceAttachments(d.attachments), d.closeRetired())
	d.attachments = openTCAttachments(d.attachments)
	// Live filters still depend on the delivery path, routing and program maps.
	if len(d.attachments) != 0 || len(d.retiredAttachments) != 0 {
		return closeErr
	}
	closeErr = E.Errors(closeErr, d.inNamespace(d.routing.Close))
	if d.routing.IsClosed() {
		d.routing = nil
	}
	closeErr = E.Errors(closeErr, d.delivery.Close())
	if d.delivery.IsClosed() {
		d.delivery = nil
	}
	if d.routing != nil || d.delivery != nil || len(d.retiredDeliveries) != 0 {
		return closeErr
	}
	if d.backend != nil {
		if err := d.backend.Close(); err != nil {
			closeErr = E.Errors(closeErr, err)
		} else {
			d.backend = nil
		}
	}
	return closeErr
}

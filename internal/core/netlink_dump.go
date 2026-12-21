//go:build with_ebpf && (linux || android)

package core

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// Route, address and link inventories are read here rather than through the
// netlink package for three reasons, all of which show on a router:
//
//   - The package asks for every route of every table and filters in userspace.
//     A socket with NETLINK_GET_STRICT_CHK (Linux 4.20) has the kernel filter,
//     so looking at the handful of routes this package owns costs the same
//     however large the main table is.
//   - It builds a Route for every message. Scanning a full table for a conflict
//     only needs a few attributes of each.
//   - It ignores NLM_F_DUMP_INTR, with which the kernel reports that the dumped
//     state changed meanwhile and entries may be missing. Acting on such a dump
//     removes routes that are still wanted.
//
// Kernels without strict checking ignore the filter, so callers still have to
// check every message they are given.

// errNetlinkDumpInterrupted reports a dump that kept being interrupted by
// concurrent changes, so its result cannot be trusted to be complete.
var errNetlinkDumpInterrupted = errors.New("network state kept changing while it was read")

const (
	netlinkDumpAttempts   = 5
	netlinkDumpBufferSize = 32 << 10
	// netlinkExtMaskSkipStats is RTEXT_FILTER_SKIP_STATS: interface statistics
	// make up most of a link dump.
	netlinkExtMaskSkipStats = 1 << 3
)

var netlinkDumpTimeout = unix.Timeval{Sec: 10}

// netlinkAttributeTypeMask is NLA_TYPE_MASK: the two bits above it are flags.
const netlinkAttributeTypeMask = 1<<14 - 1

type netlinkAttribute struct {
	attributeType uint16
	value         uint32
}

// netlinkDump calls each with the payload of every message the kernel returns
// for a dump request. begin runs before every attempt and has to drop whatever
// an earlier, interrupted attempt collected. each may stop the dump by
// returning false.
func netlinkDump(
	requestType uint16,
	header []byte,
	attributes []netlinkAttribute,
	begin func(),
	each func(payload []byte) bool,
) error {
	request := make([]byte, unix.SizeofNlMsghdr, unix.SizeofNlMsghdr+len(header)+8*len(attributes))
	request = append(request, header...)
	for _, attribute := range attributes {
		request = binary.NativeEndian.AppendUint16(request, 8)
		request = binary.NativeEndian.AppendUint16(request, attribute.attributeType)
		request = binary.NativeEndian.AppendUint32(request, attribute.value)
	}
	binary.NativeEndian.PutUint32(request[0:4], uint32(len(request)))
	binary.NativeEndian.PutUint16(request[4:6], requestType)
	binary.NativeEndian.PutUint16(request[6:8], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	buffer := make([]byte, netlinkDumpBufferSize)
	for attempt := range netlinkDumpAttempts {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * time.Millisecond)
		}
		begin()
		err := netlinkDumpOnce(request, buffer, each)
		if !errors.Is(err, errNetlinkDumpInterrupted) {
			return err
		}
	}
	return errNetlinkDumpInterrupted
}

func netlinkDumpOnce(request []byte, buffer []byte, each func(payload []byte) bool) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_ = unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1)
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &netlinkDumpTimeout)
	kernel := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err = netlinkRetryInterrupted(func() error { return unix.Sendto(fd, request, 0, kernel) }); err != nil {
		return err
	}
	interrupted := false
	for {
		var (
			n      int
			sender unix.Sockaddr
		)
		// MSG_TRUNC has the kernel report the full length of a message that did
		// not fit, instead of losing the rest of it silently.
		err = netlinkRetryInterrupted(func() error {
			var receiveErr error
			n, sender, receiveErr = unix.Recvfrom(fd, buffer, unix.MSG_TRUNC)
			return receiveErr
		})
		if err != nil {
			return err
		}
		if n > len(buffer) {
			return E.New("netlink message of ", n, " bytes exceeds the receive buffer")
		}
		if address, isNetlink := sender.(*unix.SockaddrNetlink); !isNetlink || address.Pid != 0 {
			continue
		}
		messages := buffer[:n]
		for len(messages) >= unix.SizeofNlMsghdr {
			length := int(binary.NativeEndian.Uint32(messages[0:4]))
			messageType := binary.NativeEndian.Uint16(messages[4:6])
			flags := binary.NativeEndian.Uint16(messages[6:8])
			if length < unix.SizeofNlMsghdr || length > len(messages) {
				return E.New("malformed netlink message")
			}
			payload := messages[unix.SizeofNlMsghdr:length]
			messages = messages[min((length+3)&^3, len(messages)):]
			if flags&unix.NLM_F_DUMP_INTR != 0 {
				interrupted = true
			}
			switch messageType {
			case unix.NLMSG_DONE, unix.NLMSG_ERROR:
				if len(payload) >= 4 {
					if code := int32(binary.NativeEndian.Uint32(payload[0:4])); code < 0 {
						return unix.Errno(-code)
					}
				}
				if interrupted {
					return errNetlinkDumpInterrupted
				}
				return nil
			case unix.NLMSG_NOOP:
				continue
			}
			if !each(payload) {
				return nil
			}
		}
	}
}

func netlinkRetryInterrupted(call func() error) error {
	for {
		if err := call(); !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// eachNetlinkAttribute calls visit for every route attribute in data.
func eachNetlinkAttribute(data []byte, visit func(attributeType uint16, value []byte)) {
	for len(data) >= unix.SizeofRtAttr {
		length := int(binary.NativeEndian.Uint16(data[0:2]))
		if length < unix.SizeofRtAttr || length > len(data) {
			return
		}
		visit(binary.NativeEndian.Uint16(data[2:4])&netlinkAttributeTypeMask, data[unix.SizeofRtAttr:length])
		data = data[min((length+3)&^3, len(data)):]
	}
}

func netlinkUint32(value []byte) uint32 {
	if len(value) < 4 {
		return 0
	}
	return binary.NativeEndian.Uint32(value)
}

// routeEntry holds what this package looks at in a route.
type routeEntry struct {
	family    int
	table     int
	routeType uint8
	protocol  netlink.RouteProtocol
	// destination is the invalid prefix for a message that carries a malformed
	// one, and the zero-length prefix for a default route.
	destination     netip.Prefix
	linkIndex       int
	priority        uint32
	preferredSource netip.Addr
}

// routeSelector is the filter the kernel applies when it can. Zero fields
// select everything.
type routeSelector struct {
	table     int
	protocol  netlink.RouteProtocol
	linkIndex int
}

func (s routeSelector) matches(entry routeEntry) bool {
	return (s.table == 0 || entry.table == s.table) &&
		(s.protocol == 0 || entry.protocol == s.protocol) &&
		(s.linkIndex == 0 || entry.linkIndex == s.linkIndex)
}

// dumpRoutes calls each for the routes of family that selector matches.
func dumpRoutes(family int, selector routeSelector, begin func(), each func(routeEntry) bool) error {
	header := make([]byte, unix.SizeofRtMsg)
	header[0] = uint8(family)
	header[5] = uint8(selector.protocol)
	var attributes []netlinkAttribute
	if selector.table > 0 && selector.table < 256 {
		header[4] = uint8(selector.table)
	} else if selector.table != 0 {
		attributes = append(attributes, netlinkAttribute{unix.RTA_TABLE, uint32(selector.table)})
	}
	if selector.linkIndex != 0 {
		attributes = append(attributes, netlinkAttribute{unix.RTA_OIF, uint32(selector.linkIndex)})
	}
	err := netlinkDump(unix.RTM_GETROUTE, header, attributes, begin, func(payload []byte) bool {
		entry, valid := parseRouteEntry(payload)
		// A kernel without this address family answers for the others.
		if !valid || entry.family != family || !selector.matches(entry) {
			return true
		}
		return each(entry)
	})
	switch {
	case selector.table != 0 && errors.Is(err, unix.ENOENT):
		// The kernel creates a table with its first route.
		return nil
	case selector.linkIndex != 0 && errors.Is(err, unix.ENODEV):
		return nil
	}
	return err
}

func parseRouteEntry(payload []byte) (routeEntry, bool) {
	if len(payload) < unix.SizeofRtMsg {
		return routeEntry{}, false
	}
	flags := binary.NativeEndian.Uint32(payload[8:12])
	if flags&unix.RTM_F_CLONED != 0 {
		return routeEntry{}, false
	}
	entry := routeEntry{
		family:    int(payload[0]),
		table:     int(payload[4]),
		protocol:  netlink.RouteProtocol(payload[5]),
		routeType: payload[7],
	}
	bits := int(payload[1])
	switch entry.family {
	case unix.AF_INET:
		entry.destination = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	case unix.AF_INET6:
		entry.destination = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
	}
	if bits != 0 {
		entry.destination = netip.Prefix{}
	}
	eachNetlinkAttribute(payload[unix.SizeofRtMsg:], func(attributeType uint16, value []byte) {
		switch attributeType {
		case unix.RTA_DST:
			if address, valid := netip.AddrFromSlice(value); valid {
				entry.destination = netip.PrefixFrom(address, bits).Masked()
			}
		case unix.RTA_TABLE:
			entry.table = int(netlinkUint32(value))
		case unix.RTA_OIF:
			entry.linkIndex = int(netlinkUint32(value))
		case unix.RTA_PRIORITY:
			entry.priority = netlinkUint32(value)
		case unix.RTA_PREFSRC:
			entry.preferredSource, _ = netip.AddrFromSlice(value)
		}
	})
	return entry, true
}

type addressEntry struct {
	linkIndex int
	prefix    netip.Prefix
	// local is the interface's own address, which differs from the prefix's on
	// a point-to-point interface.
	local netip.Addr
	scope uint8
	flags uint32
}

// dumpAddresses calls each for the addresses of family, on one interface if
// linkIndex is not zero.
func dumpAddresses(family int, linkIndex int, begin func(), each func(addressEntry)) error {
	header := make([]byte, unix.SizeofIfAddrmsg)
	header[0] = uint8(family)
	binary.NativeEndian.PutUint32(header[4:8], uint32(linkIndex))
	err := netlinkDump(unix.RTM_GETADDR, header, nil, begin, func(payload []byte) bool {
		if len(payload) < unix.SizeofIfAddrmsg || int(payload[0]) != family {
			return true
		}
		entry := addressEntry{
			linkIndex: int(binary.NativeEndian.Uint32(payload[4:8])),
			scope:     payload[3],
			flags:     uint32(payload[2]),
		}
		if linkIndex != 0 && entry.linkIndex != linkIndex {
			return true
		}
		var address netip.Addr
		eachNetlinkAttribute(payload[unix.SizeofIfAddrmsg:], func(attributeType uint16, value []byte) {
			switch attributeType {
			case unix.IFA_ADDRESS:
				address, _ = netip.AddrFromSlice(value)
			case unix.IFA_LOCAL:
				entry.local, _ = netip.AddrFromSlice(value)
			case unix.IFA_FLAGS:
				entry.flags = netlinkUint32(value)
			}
		})
		if !address.IsValid() {
			address = entry.local
		}
		if !entry.local.IsValid() {
			entry.local = address
		}
		if address.IsValid() {
			entry.prefix = netip.PrefixFrom(address, int(payload[1]))
			each(entry)
		}
		return true
	})
	if linkIndex != 0 && errors.Is(err, unix.ENODEV) {
		return nil
	}
	return err
}

type linkEntry struct {
	index int
	flags uint32
	// kind is the link type a virtual interface was created with, empty for a
	// physical one.
	kind string
}

// dumpLinks calls each for every interface.
func dumpLinks(begin func(), each func(linkEntry)) error {
	header := make([]byte, unix.SizeofIfInfomsg)
	attributes := []netlinkAttribute{{unix.IFLA_EXT_MASK, netlinkExtMaskSkipStats}}
	return netlinkDump(unix.RTM_GETLINK, header, attributes, begin, func(payload []byte) bool {
		if len(payload) < unix.SizeofIfInfomsg {
			return true
		}
		entry := linkEntry{
			index: int(int32(binary.NativeEndian.Uint32(payload[4:8]))),
			flags: binary.NativeEndian.Uint32(payload[8:12]),
		}
		eachNetlinkAttribute(payload[unix.SizeofIfInfomsg:], func(attributeType uint16, value []byte) {
			if attributeType != unix.IFLA_LINKINFO {
				return
			}
			eachNetlinkAttribute(value, func(infoType uint16, info []byte) {
				if infoType == unix.IFLA_INFO_KIND {
					entry.kind = unix.ByteSliceToString(info)
				}
			})
		})
		each(entry)
		return true
	})
}

// ListRoutes returns the routes of one table that carry protocol, or all of
// the table's if protocol is zero. Unlike netlink.RouteListFiltered it has the
// kernel select them where that is supported.
func ListRoutes(family int, table int, protocol netlink.RouteProtocol) ([]netlink.Route, error) {
	return listRoutesWithHandle(
		family,
		&netlink.Route{Table: table, Protocol: protocol},
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL,
	)
}

// ListInterfaceRoutes returns the routes of every table that leave through one
// interface.
func ListInterfaceRoutes(family int, linkIndex int) ([]netlink.Route, error) {
	return listRoutesWithHandle(
		family,
		&netlink.Route{Table: unix.RT_TABLE_UNSPEC, LinkIndex: linkIndex},
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_OIF,
	)
}

func listRoutesWithHandle(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error) {
	if filter.Protocol == 0 {
		mask &^= netlink.RT_FILTER_PROTOCOL
	}
	handle, err := netlink.NewHandle(unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer handle.Close()
	_ = handle.SetStrictCheck(true)
	routes, err := handle.RouteListFiltered(family, filter, mask)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENODEV) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	matching := routes[:0]
	for _, route := range routes {
		if route.Family == 0 || route.Family == family {
			matching = append(matching, route)
		}
	}
	return matching, nil
}

// InterfaceAddresses returns the addresses of one interface.
func InterfaceAddresses(family int, linkIndex int) ([]netip.Prefix, error) {
	var addresses []netip.Prefix
	err := dumpAddresses(family, linkIndex,
		func() { addresses = addresses[:0] },
		func(entry addressEntry) {
			addresses = append(addresses, netip.PrefixFrom(entry.local, entry.prefix.Bits()))
		})
	return addresses, err
}

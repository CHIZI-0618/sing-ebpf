//go:build with_ebpf && (linux || android)

package runtime

import (
	"encoding/binary"
	"errors"
	"hash/fnv"
	"net"
	"os"

	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

// route_localnet restore records survive a process crash. Their unreachable
// routes are in a table no rule references and are only ownership markers.
const (
	localnetRestoreTable                          = 2026
	localnetRestoreProtocol netlink.RouteProtocol = 85
)

func localnetRestoreName(interfaceName string) int {
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(interfaceName))
	return int(hash.Sum32())
}

func localnetRestoreRoute(interfaceIndex int, interfaceName string) netlink.Route {
	address := make(net.IP, net.IPv4len)
	binary.BigEndian.PutUint32(address, uint32(interfaceIndex))
	return netlink.Route{
		Family: unix.AF_INET,
		Dst:    &net.IPNet{IP: address, Mask: net.CIDRMask(32, 32)},
		Table:  localnetRestoreTable, Type: unix.RTN_UNREACHABLE,
		Protocol: localnetRestoreProtocol, Priority: localnetRestoreName(interfaceName),
	}
}

func localnetRestoreInterfaceIndex(route netlink.Route) (int, bool) {
	if route.Dst == nil || route.Type != unix.RTN_UNREACHABLE {
		return 0, false
	}
	address := route.Dst.IP.To4()
	if ones, bits := route.Dst.Mask.Size(); address == nil || ones != 32 || bits != 32 {
		return 0, false
	}
	return int(binary.BigEndian.Uint32(address)), true
}

func listLocalnetRestores() ([]netlink.Route, error) {
	routes, err := netlink.RouteListFiltered(unix.AF_INET,
		&netlink.Route{Table: localnetRestoreTable, Protocol: localnetRestoreProtocol},
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
	if err != nil {
		return nil, E.Cause(err, "list route_localnet restore records")
	}
	return routes, nil
}

func recordLocalnetRestore(interfaceName string) error {
	link, err := netlink.LinkByName(interfaceName)
	if err != nil {
		return E.Cause(err, "find interface ", interfaceName)
	}
	want := localnetRestoreRoute(link.Attrs().Index, interfaceName)
	routes, err := netlink.RouteListFiltered(unix.AF_INET,
		&netlink.Route{Table: localnetRestoreTable, Dst: want.Dst},
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST)
	if err != nil {
		return E.Cause(err, "check route_localnet restore record for ", interfaceName)
	}
	for _, route := range routes {
		if route.Priority == want.Priority && route.Protocol != localnetRestoreProtocol {
			return E.New("route_localnet restore record collides with a foreign route for ", interfaceName)
		}
	}
	if err = netlink.RouteReplace(&want); err != nil {
		return E.Cause(err, "record route_localnet restore for ", interfaceName)
	}
	return nil
}

func localnetRestoreRecorded(interfaceName string) (bool, error) {
	link, err := netlink.LinkByName(interfaceName)
	if err != nil {
		return false, E.Cause(err, "find interface ", interfaceName)
	}
	routes, err := listLocalnetRestores()
	if err != nil {
		return false, err
	}
	for _, route := range routes {
		if index, loaded := localnetRestoreInterfaceIndex(route); loaded &&
			index == link.Attrs().Index && route.Priority == localnetRestoreName(interfaceName) {
			return true, nil
		}
	}
	return false, nil
}

func deleteLocalnetRestore(route netlink.Route) error {
	if err := netlink.RouteDel(&route); err != nil && !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ESRCH) {
		return E.Cause(err, "remove route_localnet restore record")
	}
	return nil
}

func forgetLocalnetRestore(interfaceName string) error {
	link, err := netlink.LinkByName(interfaceName)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return nil
		}
		return E.Cause(err, "find interface ", interfaceName)
	}
	return deleteLocalnetRestore(localnetRestoreRoute(link.Attrs().Index, interfaceName))
}

// ReclaimSharedRewriteLocalnet restores settings owned by crashed runtimes.
// Live instance leases always win; if lease enumeration fails, the setting and
// its record are left untouched.
func ReclaimSharedRewriteLocalnet() error {
	routes, err := listLocalnetRestores()
	if err != nil {
		return err
	}
	var errs []error
	for _, route := range routes {
		if err = reclaimLocalnetRestore(route); err != nil {
			errs = append(errs, err)
		}
	}
	return E.Errors(errs...)
}

func reclaimLocalnetRestore(route netlink.Route) error {
	index, loaded := localnetRestoreInterfaceIndex(route)
	if !loaded {
		return deleteLocalnetRestore(route)
	}
	link, err := netlink.LinkByIndex(index)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) || errors.Is(err, unix.ENODEV) {
			return deleteLocalnetRestore(route)
		}
		return E.Cause(err, "find interface ", index)
	}
	name := link.Attrs().Name
	if route.Priority != localnetRestoreName(name) {
		return deleteLocalnetRestore(route)
	}
	key := tcSysctlLeaseKey(sharedRewriteLocalnetPath(name))
	mutex, err := lockTCSysctlLease(key)
	if err != nil {
		return err
	}
	defer mutex.Close()
	leases, listed := otherTCSysctlLeases(key, nil)
	if !listed || len(leases) != 0 {
		return nil
	}
	if err = restoreSharedRewriteLocalnet(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return deleteLocalnetRestore(route)
}

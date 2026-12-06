//go:build with_ebpf && (linux || android)

package runtime

import (
	"fmt"

	"github.com/sagernet/netlink/nl"
	"golang.org/x/sys/unix"
)

// Netkit was added by Linux 6.7 (CONFIG_NETKIT).  We deliberately create an
// L2 pair: the isolated delivery programs consume an Ethernet frame and use
// the peer's MAC as their redirect destination.  L3 netkit would require a
// separate raw-IP program family and must not be mistaken for a faster veth.
// SagerNet/netlink currently has no netkit creation API; reuse its rtnetlink
// encoder for the small RTM_NEWLINK request and its generic link API thereafter.
func addTCNetkitPair(hostName, peerName string, peerNamespace int) error {
	req := nl.NewNetlinkRequest(unix.RTM_NEWLINK, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK)
	msg := nl.NewIfInfomsg(unix.AF_UNSPEC)
	req.AddData(msg)
	req.AddData(nl.NewRtAttr(unix.IFLA_IFNAME, nl.NonZeroTerminated(hostName)))
	req.AddData(nl.NewRtAttr(unix.IFLA_MTU, nl.Uint32Attr(65535)))

	linkInfo := nl.NewRtAttr(unix.IFLA_LINKINFO, nil)
	linkInfo.AddRtAttr(nl.IFLA_INFO_KIND, nl.NonZeroTerminated("netkit"))
	data := linkInfo.AddRtAttr(nl.IFLA_INFO_DATA, nil)
	data.AddRtAttr(unix.IFLA_NETKIT_MODE, nl.Uint32Attr(uint32(unix.NETKIT_L2)))
	peer := data.AddRtAttr(unix.IFLA_NETKIT_PEER_INFO|unix.NLA_F_NESTED, nil)
	nl.NewIfInfomsgChild(peer, unix.AF_UNSPEC)
	peer.AddRtAttr(unix.IFLA_IFNAME, nl.NonZeroTerminated(peerName))
	peer.AddRtAttr(unix.IFLA_MTU, nl.Uint32Attr(65535))
	peer.AddRtAttr(unix.IFLA_NET_NS_FD, nl.Uint32Attr(uint32(peerNamespace)))
	req.AddData(linkInfo)
	if _, err := req.Execute(unix.NETLINK_ROUTE, 0); err != nil {
		return fmt.Errorf("create netkit L2 pair: %w", err)
	}
	return nil
}

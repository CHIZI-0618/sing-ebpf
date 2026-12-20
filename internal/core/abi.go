//go:build with_ebpf && (linux || android)

package core

const (
	ProtocolTCP = 6
	ProtocolUDP = 17

	SocketMetadataSelfBypass      = 1 << 0
	SocketMetadataPolicyBypass    = 1 << 1
	SocketMetadataPolicyIntercept = 1 << 2

	addressFamilyIPv4 = 2
	addressFamilyIPv6 = 10
)

type tcMACKey struct {
	Address  MACAddress
	Reserved [2]byte
}

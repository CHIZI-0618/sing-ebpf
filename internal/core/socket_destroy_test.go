//go:build with_ebpf && (linux || android)

package core

import (
	"encoding/binary"
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func testUDPDestroyMessage(cookie uint64, family byte) []byte {
	payload := testInetDiagMessage(cookie)
	payload[0] = family
	attr := make([]byte, 8)
	binary.NativeEndian.PutUint16(attr[:2], 5)
	binary.NativeEndian.PutUint16(attr[2:4], inetDiagProtocol)
	attr[4] = unix.IPPROTO_UDP
	return appendTestNetlinkMessage(nil, unix.SOCK_DIAG_BY_FAMILY, 0, append(payload, attr...))
}

func TestParseUDPDestroyMessage(t *testing.T) {
	first := testUDPDestroyMessage(7, unix.AF_INET)
	second := testUDPDestroyMessage(8, unix.AF_INET6)
	cookie, rest, err := parseUDPDestroyMessage(append(first, second...))
	if err != nil || cookie != 7 || len(rest) != len(second) {
		t.Fatalf("first event: cookie=%d rest=%d error=%v", cookie, len(rest), err)
	}
	cookie, rest, err = parseUDPDestroyMessage(rest)
	if err != nil || cookie != 8 || len(rest) != 0 {
		t.Fatalf("second event: cookie=%d rest=%d error=%v", cookie, len(rest), err)
	}
}

func TestParseUDPDestroyMessageRejectsUntrustedEvidence(t *testing.T) {
	for _, name := range []string{"short_header", "short_payload", "no_protocol", "tcp", "sequence", "pid", "flags", "family", "zero_cookie", "no_cookie", "attribute"} {
		t.Run(name, func(t *testing.T) {
			data := testUDPDestroyMessage(7, unix.AF_INET)
			switch name {
			case "short_header":
				data = data[:4]
			case "short_payload":
				data = appendTestNetlinkMessage(nil, unix.SOCK_DIAG_BY_FAMILY, 0, []byte{unix.AF_INET})
			case "no_protocol":
				data = data[:len(data)-8]
				binary.NativeEndian.PutUint32(data[:4], uint32(len(data)))
			case "tcp":
				data[len(data)-4] = unix.IPPROTO_TCP
			case "sequence":
				binary.NativeEndian.PutUint32(data[8:12], 1)
			case "pid":
				binary.NativeEndian.PutUint32(data[12:16], 1)
			case "flags":
				binary.NativeEndian.PutUint16(data[6:8], unix.NLM_F_DUMP_INTR)
			case "family":
				data[unix.NLMSG_HDRLEN] = unix.AF_UNIX
			case "zero_cookie":
				data = testUDPDestroyMessage(0, unix.AF_INET)
			case "no_cookie":
				data = testUDPDestroyMessage(^uint64(0), unix.AF_INET)
			case "attribute":
				binary.NativeEndian.PutUint16(data[len(data)-8:], 3)
			}
			if _, _, err := parseUDPDestroyMessage(data); !errors.Is(err, unix.EBADMSG) {
				t.Fatalf("error=%v, want EBADMSG", err)
			}
		})
	}
	if _, _, err := parseUDPDestroyMessage(appendTestNetlinkMessage(nil, unix.NLMSG_OVERRUN, 0, nil)); !errors.Is(err, unix.ENOBUFS) {
		t.Fatalf("overrun error=%v", err)
	}
}

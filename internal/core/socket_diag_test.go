//go:build with_ebpf && (linux || android)

package core

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

func appendTestNetlinkMessage(buffer []byte, messageType uint16, sequence uint32, payload []byte) []byte {
	length := unix.NLMSG_HDRLEN + len(payload)
	message := make([]byte, (length+unix.NLMSG_ALIGNTO-1)&^(unix.NLMSG_ALIGNTO-1))
	binary.NativeEndian.PutUint32(message[0:4], uint32(length))
	binary.NativeEndian.PutUint16(message[4:6], messageType)
	binary.NativeEndian.PutUint32(message[8:12], sequence)
	copy(message[unix.NLMSG_HDRLEN:], payload)
	return append(buffer, message...)
}

func testInetDiagMessage(cookie uint64) []byte {
	payload := make([]byte, inetDiagMessageMinimumSize)
	payload[0] = unix.AF_INET
	binary.NativeEndian.PutUint32(payload[inetDiagMessageCookieOffset:], uint32(cookie))
	binary.NativeEndian.PutUint32(payload[inetDiagMessageCookieOffset+4:], uint32(cookie>>32))
	return payload
}

func testNetlinkStatus(status int32) []byte {
	payload := make([]byte, 4)
	binary.NativeEndian.PutUint32(payload, uint32(status))
	return payload
}

func TestEncodeInetDiagDumpRequest(t *testing.T) {
	message := encodeInetDiagDumpRequest(7, unix.AF_INET6, unix.IPPROTO_UDP)
	if len(message) != unix.NLMSG_HDRLEN+inetDiagRequestSize || binary.NativeEndian.Uint32(message[0:4]) != uint32(len(message)) {
		t.Fatalf("request length = %d", len(message))
	}
	if binary.NativeEndian.Uint16(message[4:6]) != unix.SOCK_DIAG_BY_FAMILY ||
		binary.NativeEndian.Uint16(message[6:8]) != unix.NLM_F_REQUEST|unix.NLM_F_DUMP ||
		binary.NativeEndian.Uint32(message[8:12]) != 7 {
		t.Fatalf("request header = %x", message[:unix.NLMSG_HDRLEN])
	}
	request := message[unix.NLMSG_HDRLEN:]
	if request[0] != unix.AF_INET6 || request[1] != unix.IPPROTO_UDP || binary.NativeEndian.Uint32(request[4:8]) != inetDiagAllStates {
		t.Fatalf("request body = %x", request)
	}
}

func TestParseInetDiagMessagesCollectsCookies(t *testing.T) {
	var buffer []byte
	buffer = appendTestNetlinkMessage(buffer, unix.SOCK_DIAG_BY_FAMILY, 3, testInetDiagMessage(0x1_0000_0002))
	buffer = appendTestNetlinkMessage(buffer, unix.SOCK_DIAG_BY_FAMILY, 2, testInetDiagMessage(9))
	buffer = appendTestNetlinkMessage(buffer, unix.SOCK_DIAG_BY_FAMILY, 3, testInetDiagMessage(5))
	live := make(map[uint64]struct{})
	done, err := parseInetDiagMessages(buffer, 3, live)
	if err != nil || done {
		t.Fatalf("partial dump done=%v err=%v", done, err)
	}
	buffer = appendTestNetlinkMessage(nil, unix.NLMSG_DONE, 3, testNetlinkStatus(0))
	if done, err = parseInetDiagMessages(buffer, 3, live); err != nil || !done {
		t.Fatalf("final dump done=%v err=%v", done, err)
	}
	if len(live) != 2 {
		t.Fatalf("live cookies = %v", live)
	}
	for _, cookie := range []uint64{0x1_0000_0002, 5} {
		if _, loaded := live[cookie]; !loaded {
			t.Fatalf("missing cookie %#x in %v", cookie, live)
		}
	}
}

func TestParseInetDiagMessagesReportsErrors(t *testing.T) {
	for _, messageType := range []uint16{unix.NLMSG_ERROR, unix.NLMSG_DONE} {
		buffer := appendTestNetlinkMessage(nil, messageType, 1, testNetlinkStatus(-int32(unix.ENOENT)))
		if done, err := parseInetDiagMessages(buffer, 1, map[uint64]struct{}{}); !done || !errors.Is(err, unix.ENOENT) {
			t.Fatalf("message type %d: done=%v err=%v", messageType, done, err)
		}
	}
	buffer := appendTestNetlinkMessage(nil, unix.SOCK_DIAG_BY_FAMILY, 1, make([]byte, inetDiagMessageMinimumSize-1))
	if _, err := parseInetDiagMessages(buffer, 1, map[uint64]struct{}{}); !errors.Is(err, unix.EBADMSG) {
		t.Fatalf("short diagnostic message err=%v", err)
	}
	buffer = appendTestNetlinkMessage(nil, unix.SOCK_DIAG_BY_FAMILY, 1, testInetDiagMessage(1))
	binary.NativeEndian.PutUint32(buffer[0:4], uint32(len(buffer)+4))
	if _, err := parseInetDiagMessages(buffer, 1, map[uint64]struct{}{}); !errors.Is(err, unix.EBADMSG) {
		t.Fatalf("overlong netlink message err=%v", err)
	}
}

func TestUDPSocketDiagUnavailable(t *testing.T) {
	for _, err := range []error{E.Cause(unix.ENOENT, "dump UDP sockets"), E.Cause(unix.EPROTONOSUPPORT, "open socket diagnostics")} {
		if !udpSocketDiagUnavailable(err) {
			t.Fatalf("%v was not classified as unavailable", err)
		}
	}
	for _, err := range []error{nil, E.Cause(unix.EPERM, "open socket diagnostics"), unix.EBADMSG} {
		if udpSocketDiagUnavailable(err) {
			t.Fatalf("%v was classified as unavailable", err)
		}
	}
}

func TestParseInetDiagMessagesRejectsIncompleteDump(t *testing.T) {
	interrupted := appendTestNetlinkMessage(nil, unix.NLMSG_DONE, 1, testNetlinkStatus(0))
	binary.NativeEndian.PutUint16(interrupted[6:8], unix.NLM_F_DUMP_INTR)
	for _, test := range []struct {
		name string
		data []byte
		err  error
	}{
		{"interrupted", interrupted, unix.EINTR},
		{"overrun", appendTestNetlinkMessage(nil, unix.NLMSG_OVERRUN, 0, nil), unix.ENOBUFS},
		{"trailing_header", append(appendTestNetlinkMessage(nil, unix.SOCK_DIAG_BY_FAMILY, 1, testInetDiagMessage(7)), 1), unix.EBADMSG},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseInetDiagMessages(test.data, 1, make(map[uint64]struct{})); !errors.Is(err, test.err) {
				t.Fatalf("incomplete dump error = %v, want %v", err, test.err)
			}
		})
	}
}

func TestForeignNetworkNamespaceInUse(t *testing.T) {
	root := t.TempDir()
	createNamespace := func(process string) string {
		t.Helper()
		directory := filepath.Join(root, process, "ns")
		if err := os.MkdirAll(directory, 0o755); err != nil {
			t.Fatal(err)
		}
		return filepath.Join(directory, "net")
	}
	shared := createNamespace("1")
	if err := os.WriteFile(shared, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(shared, createNamespace("2")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "3"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "self"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var reference unix.Stat_t
	if err := unix.Stat(shared, &reference); err != nil {
		t.Fatal(err)
	}
	foreign, err := foreignNetworkNamespaceInUse(root, reference)
	if err != nil || foreign {
		t.Fatalf("shared namespace foreign=%v err=%v", foreign, err)
	}
	if err = os.WriteFile(createNamespace("4"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if foreign, err = foreignNetworkNamespaceInUse(root, reference); err != nil || !foreign {
		t.Fatalf("separate namespace foreign=%v err=%v", foreign, err)
	}
}

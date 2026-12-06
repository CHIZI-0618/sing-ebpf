//go:build with_ebpf && (linux || android)

package core

import (
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMapConsumeCommandSelection(t *testing.T) {
	for _, commandErr := range []error{nil, unix.ENOENT, unix.ENOSYS, unix.EINVAL, unix.EOPNOTSUPP, linuxErrnoNotSupported, unix.EPERM, unix.EBADF, unix.EIO} {
		t.Run(fmtError(commandErr), func(t *testing.T) {
			var mode atomic.Int32
			var commands []uintptr
			operation := func(command uintptr) error {
				commands = append(commands, command)
				if command == bpfMapLookupAndDeleteElem {
					return commandErr
				}
				return nil
			}
			consumed, err := consumeMapElementWith(&mode, operation)
			wantCommands := []uintptr{bpfMapLookupAndDeleteElem}
			wantMode := mapLookupAndDeleteUnknown
			switch {
			case commandErr == nil || errors.Is(commandErr, unix.ENOENT):
				wantMode = mapLookupAndDeleteSupported
				if consumed != (commandErr == nil) || !errors.Is(err, commandErr) {
					t.Fatalf("consumed=%v err=%v", consumed, err)
				}
			case mapLookupAndDeleteUnavailable(commandErr):
				wantMode = mapLookupAndDeleteUnsupported
				wantCommands = append(wantCommands, bpfMapLookupElem)
				if consumed || err != nil {
					t.Fatalf("lookup fallback: consumed=%v err=%v", consumed, err)
				}
				// A later operation must not retry the unsupported command.
				_, _ = consumeMapElementWith(&mode, operation)
				wantCommands = append(wantCommands, bpfMapLookupElem)
			default:
				if consumed || !errors.Is(err, commandErr) {
					t.Fatalf("unexpected fallback: consumed=%v err=%v", consumed, err)
				}
			}
			if mode.Load() != wantMode || !slices.Equal(commands, wantCommands) {
				t.Fatalf("mode=%d commands=%v, want %d %v", mode.Load(), commands, wantMode, wantCommands)
			}
		})
	}
}

func fmtError(err error) string {
	if err == nil {
		return "success"
	}
	return err.Error()
}

func TestMapConsumePreservesSubsequentPublication(t *testing.T) {
	for _, unsupported := range []bool{false, true} {
		name := "atomic"
		if unsupported {
			name = "lookup_only"
		}
		t.Run(name, func(t *testing.T) {
			var mode atomic.Int32
			current, result := uint64(1), uint64(0)
			operation := func(command uintptr) error {
				if command == bpfMapLookupAndDeleteElem && unsupported {
					return unix.EOPNOTSUPP
				}
				if command != bpfMapLookupAndDeleteElem && command != bpfMapLookupElem {
					t.Fatalf("non-atomic deletion attempted: %d", command)
				}
				result = current
				if command == bpfMapLookupAndDeleteElem {
					current = 0
				}
				// A publisher replaces the tuple after the syscall's read but
				// before the consumer resumes. There must be no second delete.
				current = 2
				return nil
			}
			consumed, err := consumeMapElementWith(&mode, operation)
			if err != nil || consumed == unsupported || result != 1 || current != 2 {
				t.Fatalf("consumed=%v err=%v result=%d current=%d", consumed, err, result, current)
			}
		})
	}
}

func TestMapConsumeLateSuccessDoesNotUndoFallback(t *testing.T) {
	var mode atomic.Int32
	started, resume, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		_, err := consumeMapElementWith(&mode,
			func(uintptr) error {
				close(started)
				<-resume
				return nil
			})
		done <- err
	}()
	<-started
	_, err := consumeMapElementWith(&mode,
		func(command uintptr) error {
			if command == bpfMapLookupAndDeleteElem {
				return unix.EOPNOTSUPP
			}
			return nil
		})
	close(resume)
	if lateErr := <-done; err != nil || lateErr != nil || mode.Load() != mapLookupAndDeleteUnsupported {
		t.Fatalf("fallback lost: err=%v late=%v mode=%d", err, lateErr, mode.Load())
	}
}

func TestMapConsumeFallbackLookupError(t *testing.T) {
	for _, lookupErr := range []error{unix.ENOENT, unix.EIO} {
		t.Run(lookupErr.Error(), func(t *testing.T) {
			var mode atomic.Int32
			consumed, err := consumeMapElementWith(&mode,
				func(command uintptr) error {
					if command == bpfMapLookupAndDeleteElem {
						return unix.EINVAL
					}
					return lookupErr
				})
			if consumed || !errors.Is(err, lookupErr) || mode.Load() != mapLookupAndDeleteUnsupported {
				t.Fatalf("consumed=%v err=%v mode=%d", consumed, err, mode.Load())
			}
		})
	}
}

func TestMapConsumeSelection(t *testing.T) {
	for _, mode := range []int32{mapLookupAndDeleteUnknown, mapLookupAndDeleteSupported, mapLookupAndDeleteUnsupported} {
		selection := mapConsumeSelection(mode)
		if selection.Requested != "lookup_and_delete" {
			t.Fatalf("wrong requested backend: %+v", selection)
		}
		switch mode {
		case mapLookupAndDeleteUnknown:
			if selection.Verified || selection.Selected != "" {
				t.Fatalf("unverified command advertised as selected: %+v", selection)
			}
		case mapLookupAndDeleteSupported:
			if !selection.Verified || selection.Selected != "lookup_and_delete" {
				t.Fatalf("atomic consume not selected: %+v", selection)
			}
		case mapLookupAndDeleteUnsupported:
			if !selection.Verified || selection.Selected != "lookup_only" || selection.FallbackReason != "lookup_and_delete_unavailable" {
				t.Fatalf("fallback not reported: %+v", selection)
			}
		}
	}
}

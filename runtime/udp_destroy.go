//go:build with_ebpf && (linux || android)

package runtime

import (
	"context"
	"errors"
	"sync"

	core "github.com/CHIZI-0618/sing-ebpf"

	"golang.org/x/sys/unix"
)

type udpDestroyBackend interface {
	OpenUDPDestroyReader() (core.UDPDestroyReader, error)
	ReclaimDestroyedUDPSocket(cookie uint64) (bool, error)
}

type udpDestroySource struct {
	backend udpDestroyBackend
	cookies chan uint64
	loss    chan struct{}
	failed  chan error
	stop    func()
}

func (s *UDPRecoveryScheduler) openDestroySource(ctx context.Context) *udpDestroySource {
	if !s.config.EnableDestroyNotifications {
		return nil
	}
	backend, ok := s.backend.(udpDestroyBackend)
	if !ok {
		s.destroyFallback.Store("backend does not support UDP destroy notifications")
		return nil
	}
	reader, err := backend.OpenUDPDestroyReader()
	if err != nil {
		s.destroyFallback.Store(err.Error())
		return nil
	}
	source := &udpDestroySource{
		backend: backend, cookies: make(chan uint64, s.config.QueueSize),
		loss: make(chan struct{}, 1), failed: make(chan error, 1),
	}
	done := make(chan struct{})
	var closeOnce sync.Once
	closeReader := func() { closeOnce.Do(func() { _ = reader.Close() }) }
	stopCancel := context.AfterFunc(ctx, closeReader)
	source.stop = func() {
		stopCancel()
		closeReader()
		<-done
	}
	go func() {
		defer close(done)
		for {
			cookie, err := reader.Read()
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				if errors.Is(err, unix.ENOBUFS) || errors.Is(err, unix.EMSGSIZE) {
					// These count loss incidents, not a known number of lost
					// notifications. Kernel allocation loss may be silent.
					s.destroyLosses.Add(1)
					coalescedWake(source.loss)
					continue
				}
				s.destroyFailures.Add(1)
				source.failed <- err
				return
			}
			select {
			case source.cookies <- cookie:
			default:
				s.destroyOverflows.Add(1)
				coalescedWake(source.loss)
			}
		}
	}()
	return source
}

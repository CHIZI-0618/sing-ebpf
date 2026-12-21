//go:build with_ebpf && (linux || android)

package core

import (
	"testing"
	"time"
)

func TestTCReleasedReturnQueueOrderAndBound(t *testing.T) {
	var store tcReturnStore
	grace := uint64(time.Second)
	entry := func(port uint16, at uint64) tcReleasedReturn {
		return tcReleasedReturn{reference: tcReturnReference{key: tcAssignKey{SourcePort: port}, generation: 1}, releasedNS: at}
	}
	for i := uint16(0); i < 5; i++ {
		store.queueReleasedLocked(entry(i, uint64(i)*uint64(time.Second)), 3)
	}
	if pending := len(store.released) - store.releasedHead; pending != 3 {
		t.Fatalf("queue kept %d entries, want 3", pending)
	}
	if store.releasedDueLocked(3*uint64(time.Second)-1, grace) {
		t.Fatal("entry released at 2s is due before 3s")
	}
	for want := uint16(2); want < 5; want++ {
		got, ok := store.nextDueReleasedLocked(uint64(want+1)*uint64(time.Second), grace)
		if !ok || got.reference.key.SourcePort != want {
			t.Fatalf("pop at %ds: got %+v ok=%v, want port %d", want+1, got, ok, want)
		}
	}
	if _, ok := store.nextDueReleasedLocked(^uint64(0)>>1, grace); ok {
		t.Fatal("empty queue returned an entry")
	}
	if store.released == nil || store.releasedHead != 0 || len(store.released) != 0 {
		t.Fatalf("drained queue not reset: head=%d len=%d", store.releasedHead, len(store.released))
	}
}

func TestTCReleasedReturnQueueDropsLargeBacking(t *testing.T) {
	var store tcReturnStore
	for i := 0; i < 1000; i++ {
		store.queueReleasedLocked(tcReleasedReturn{releasedNS: 1}, 4096)
	}
	for {
		if _, ok := store.nextDueReleasedLocked(10, 1); !ok {
			break
		}
	}
	if store.released != nil {
		t.Fatalf("drained queue kept %d slots", cap(store.released))
	}
}

func TestTCReturnReleaseQueuesOnlyLastReference(t *testing.T) {
	backend := &TCBackend{}
	backend.flowStore.assignment.capacity = 16
	ref := tcReturnReference{key: tcAssignKey{SourcePort: 1}, generation: 7}
	backend.flowStore.returns.references = map[tcReturnReference]uint32{ref: 2}
	handle := TCReturnHandle{reference: ref, owner: backend}
	handle.Release()
	if pending := len(backend.flowStore.returns.released); pending != 0 {
		t.Fatalf("release with a remaining consumer queued %d routes", pending)
	}
	handle.Release()
	if pending := len(backend.flowStore.returns.released); pending != 1 {
		t.Fatalf("last release queued %d routes, want 1", pending)
	}
	// A stale or repeated release must not queue the route again.
	handle.Release()
	if pending := len(backend.flowStore.returns.released); pending != 1 {
		t.Fatalf("repeated release queued %d routes, want 1", pending)
	}
}

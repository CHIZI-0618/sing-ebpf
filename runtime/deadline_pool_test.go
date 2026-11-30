//go:build with_ebpf && (linux || android)

package runtime

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type deadlinePoolTestValue struct {
	closed atomic.Bool
}

func newDeadlinePoolForTest(capacity int64, idle time.Duration) *DeadlinePool[int, *deadlinePoolTestValue] {
	return NewDeadlinePool(DeadlinePoolConfig[int, *deadlinePoolTestValue]{
		Capacity: capacity, Shards: 4, IdleTimeout: idle, InUseRetry: time.Millisecond,
		Shard: func(key, shards int) int { return key % shards },
		Close: func(value *deadlinePoolTestValue) error {
			value.closed.Store(true)
			return nil
		},
	})
}

func TestDeadlinePoolBoundsAndEvicts(t *testing.T) {
	pool := newDeadlinePoolForTest(2, time.Minute)
	defer pool.Close()
	create := func(int) (*deadlinePoolTestValue, error) { return new(deadlinePoolTestValue), nil }
	first, err := pool.Acquire(1, create)
	if err != nil {
		t.Fatal(err)
	}
	second, err := pool.Acquire(2, create)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Acquire(3, create); !errors.Is(err, ErrDeadlinePoolCapacity) {
		t.Fatalf("in-use capacity error = %v", err)
	}
	first.Release()
	third, err := pool.Acquire(3, create)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Value().closed.Load() {
		t.Fatal("oldest idle value was not closed")
	}
	second.Release()
	third.Release()
	snapshot := pool.Snapshot()
	if snapshot.Count != 2 || snapshot.Peak != 2 || snapshot.Evicted != 1 || snapshot.CapacityRejected != 1 {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
}

func TestDeadlinePoolLeasePreventsIdleEviction(t *testing.T) {
	pool := newDeadlinePoolForTest(1, time.Millisecond)
	defer pool.Close()
	lease, err := pool.Acquire(1, func(int) (*deadlinePoolTestValue, error) { return new(deadlinePoolTestValue), nil })
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Millisecond)
	pool.sweepIdleAt(time.Now())
	if lease.Value().closed.Load() {
		t.Fatal("leased value was evicted")
	}
	lease.Release()
	lease.Release()
	time.Sleep(2 * time.Millisecond)
	pool.sweepIdleAt(time.Now())
	if !lease.Value().closed.Load() {
		t.Fatal("released idle value was not evicted")
	}
}

func TestDeadlinePoolSweeperAndReset(t *testing.T) {
	pool := newDeadlinePoolForTest(2, 5*time.Millisecond)
	defer pool.Close()
	pool.Start(context.Background())
	defer pool.Stop()
	lease, err := pool.Acquire(1, func(int) (*deadlinePoolTestValue, error) { return new(deadlinePoolTestValue), nil })
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	for pool.Snapshot().Count != 0 {
		select {
		case <-deadline.C:
			t.Fatal("sweeper did not reclaim idle value")
		case <-time.After(time.Millisecond):
		}
	}
	lease, err = pool.Acquire(2, func(int) (*deadlinePoolTestValue, error) { return new(deadlinePoolTestValue), nil })
	if err != nil {
		t.Fatal(err)
	}
	lease.Release()
	if err = pool.Reset(); err != nil {
		t.Fatal(err)
	}
	if !lease.Value().closed.Load() || pool.Snapshot().Count != 0 {
		t.Fatal("reset did not close and remove values")
	}
}

func BenchmarkDeadlinePoolAcquireHit(b *testing.B) {
	pool := newDeadlinePoolForTest(1, time.Minute)
	defer pool.Close()
	lease, err := pool.Acquire(1, func(int) (*deadlinePoolTestValue, error) { return new(deadlinePoolTestValue), nil })
	if err != nil {
		b.Fatal(err)
	}
	lease.Release()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		lease, acquireErr := pool.Acquire(1, nil)
		if acquireErr != nil {
			b.Fatal(acquireErr)
		}
		lease.Release()
	}
}

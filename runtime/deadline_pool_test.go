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

func createDeadlineValue(int) (*deadlinePoolTestValue, error) {
	return new(deadlinePoolTestValue), nil
}

func TestDeadlinePoolBoundsAndEvicts(t *testing.T) {
	pool := newDeadlinePoolForTest(2, time.Minute)
	defer pool.Close()
	var first *deadlinePoolTestValue
	if err := pool.Use(2, createDeadlineValue, func(second *deadlinePoolTestValue) {
		if err := pool.Use(1, createDeadlineValue, func(value *deadlinePoolTestValue) {
			first = value
			if err := pool.Use(3, createDeadlineValue, nil); !errors.Is(err, ErrDeadlinePoolCapacity) {
				t.Fatalf("in-use capacity error = %v", err)
			}
		}); err != nil {
			t.Fatal(err)
		}
		if err := pool.Use(3, createDeadlineValue, func(*deadlinePoolTestValue) {}); err != nil {
			t.Fatal(err)
		}
		if !first.closed.Load() || second.closed.Load() {
			t.Fatal("eviction did not select the only idle entry")
		}
	}); err != nil {
		t.Fatal(err)
	}
	snapshot := pool.Snapshot()
	if snapshot.Count != 2 || snapshot.Peak != 2 || snapshot.Evicted != 1 || snapshot.CapacityRejected != 1 {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
}

func TestDeadlinePoolConcurrentUse(t *testing.T) {
	pool := newDeadlinePoolForTest(1, time.Millisecond)
	defer pool.Close()
	started, finish := make(chan *deadlinePoolTestValue), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- pool.Use(1, createDeadlineValue, func(v *deadlinePoolTestValue) {
			started <- v
			<-finish
		})
	}()
	value := <-started
	err := pool.Use(1, createDeadlineValue, func(v *deadlinePoolTestValue) {
		if v != value {
			t.Error("concurrent callers received different values")
		}
	})
	pool.sweepIdleAt(time.Now().Add(time.Second))
	if err != nil || value.closed.Load() {
		t.Errorf("in-use value evicted or unavailable: %v", err)
	}
	close(finish)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	pool.sweepIdleAt(time.Now().Add(2 * time.Second))
	if !value.closed.Load() {
		t.Fatal("idle value not evicted")
	}
}

func TestDeadlinePoolUsePanic(t *testing.T) {
	pool := newDeadlinePoolForTest(1, time.Minute)
	defer pool.Close()
	func() {
		defer func() {
			if recover() != "stop" {
				t.Fatal("unexpected panic result")
			}
		}()
		_ = pool.Use(1, createDeadlineValue, func(*deadlinePoolTestValue) { panic("stop") })
	}()
	if err := pool.Use(2, createDeadlineValue, func(*deadlinePoolTestValue) {}); err != nil {
		t.Fatal(err)
	}
}

func TestDeadlinePoolSweeperAndReset(t *testing.T) {
	pool := newDeadlinePoolForTest(2, 5*time.Millisecond)
	defer pool.Close()
	pool.Start(context.Background())
	defer pool.Stop()
	var value *deadlinePoolTestValue
	save := func(v *deadlinePoolTestValue) { value = v }
	if err := pool.Use(1, createDeadlineValue, save); err != nil {
		t.Fatal(err)
	}
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	for pool.Snapshot().Count != 0 {
		select {
		case <-deadline.C:
			t.Fatal("sweeper did not reclaim idle value")
		case <-time.After(time.Millisecond):
		}
	}
	pool.Stop()
	if !value.closed.Load() || pool.Snapshot().Evicted != 1 {
		t.Fatal("idle sweep did not close and count the expired entry")
	}
	if err := pool.Use(2, createDeadlineValue, save); err != nil {
		t.Fatal(err)
	}
	if err := pool.Reset(); err != nil {
		t.Fatal(err)
	}
	if !value.closed.Load() || pool.Snapshot().Count != 0 {
		t.Fatal("reset did not close and remove values")
	}
}

func BenchmarkDeadlinePoolAcquireHit(b *testing.B) {
	pool := newDeadlinePoolForTest(1, time.Minute)
	defer pool.Close()
	use := func(*deadlinePoolTestValue) {}
	if err := pool.Use(1, createDeadlineValue, use); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := pool.Use(1, createDeadlineValue, use); err != nil {
			b.Fatal(err)
		}
	}
}

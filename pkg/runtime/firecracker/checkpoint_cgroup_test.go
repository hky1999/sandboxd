// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sync/semaphore"
)

func TestFirecrackerCheckpointCgroupMigration(t *testing.T) {
	for _, test := range []struct {
		name          string
		snapshotErr   error
		cancelContext bool
	}{
		{name: "success"},
		{name: "snapshot failure", snapshotErr: errors.New("snapshot failed")},
		{name: "context cancellation", cancelContext: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var events []string
			move := func(path string, pid int) error {
				events = append(events, fmt.Sprintf("move:%s:%d", path, pid))
				return nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if test.cancelContext {
				cancel()
			}
			err := withFirecrackerProcessInCheckpointCgroup(
				"/akernel/sbox-test",
				firecrackerCheckpointCgroup,
				42,
				func() error {
					events = append(events, "snapshot")
					if test.cancelContext {
						return ctx.Err()
					}
					return test.snapshotErr
				},
				move,
				func() error {
					events = append(events, "terminate")
					return nil
				},
			)
			wantErr := test.snapshotErr
			if test.cancelContext {
				wantErr = context.Canceled
			}
			if !errors.Is(err, wantErr) {
				t.Fatalf("error = %v, want %v", err, wantErr)
			}
			want := []string{
				"move:/sandboxd-firecracker-checkpoint:42",
				"snapshot",
				"move:/akernel/sbox-test:42",
			}
			if fmt.Sprint(events) != fmt.Sprint(want) {
				t.Fatalf("events = %v, want %v", events, want)
			}
		})
	}
}

func TestFirecrackerCheckpointCgroupInitialMoveFailure(t *testing.T) {
	moveErr := errors.New("move failed")
	snapshotCalled := false
	terminateCalled := false
	err := withFirecrackerProcessInCheckpointCgroup(
		"/akernel/sbox-test",
		firecrackerCheckpointCgroup,
		42,
		func() error {
			snapshotCalled = true
			return nil
		},
		func(string, int) error { return moveErr },
		func() error {
			terminateCalled = true
			return nil
		},
	)
	if !errors.Is(err, moveErr) {
		t.Fatalf("error = %v, want %v", err, moveErr)
	}
	if snapshotCalled || terminateCalled {
		t.Fatalf(
			"snapshot called = %t, terminate called = %t",
			snapshotCalled, terminateCalled,
		)
	}
}

func TestFirecrackerCheckpointCgroupRollbackFailureStopsVMM(t *testing.T) {
	rollbackErr := errors.New("rollback failed")
	terminateErr := errors.New("VMM survived")
	moveCount := 0
	terminated := false
	err := withFirecrackerProcessInCheckpointCgroup(
		"/akernel/sbox-test",
		firecrackerCheckpointCgroup,
		42,
		func() error { return nil },
		func(string, int) error {
			moveCount++
			if moveCount == 2 {
				return rollbackErr
			}
			return nil
		},
		func() error {
			terminated = true
			return terminateErr
		},
	)
	if !errors.Is(err, rollbackErr) || !errors.Is(err, terminateErr) {
		t.Fatalf("error = %v, want rollback and termination failures", err)
	}
	if !terminated {
		t.Fatal("VMM was not terminated after cgroup rollback failure")
	}
}

func TestFirecrackerCheckpointRejectsRootSourceCgroup(t *testing.T) {
	moveCalled := false
	err := withFirecrackerProcessInCheckpointCgroup(
		"/",
		firecrackerCheckpointCgroup,
		42,
		func() error { return nil },
		func(string, int) error {
			moveCalled = true
			return nil
		},
		func() error { return nil },
	)
	if err == nil || moveCalled {
		t.Fatalf("error = %v, move called = %t", err, moveCalled)
	}
}

func TestReserveCaptureByMemory(t *testing.T) {
	const limit = 2048 << 20
	h := &Handler{checkpointMemoryMax: limit, captureMemory: semaphore.NewWeighted(limit)}
	take := func(size uint32) func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		reservation, err := h.reserveCapture(ctx, int64(size)<<20)
		require.NoError(t, err)
		return reservation.release
	}
	first, second := take(1536), take(512)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	_, err := h.reserveCapture(ctx, 512<<20)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	first()
	first()
	take(1536)()
	second()
	take(4096)()
	take(0)()
	unbounded := &Handler{}
	reservation, err := unbounded.reserveCapture(t.Context(), 8192<<20)
	require.NoError(t, err)
	reservation.release()
}

func TestSealedCaptureCharge(t *testing.T) {
	// The same RAM size can produce completely different sparse captures.
	const ram = 1024
	vm := &firecrackerInstance{}
	require.Equal(t, int64(ram)<<20, (&firecrackerInstance{bufferedBoot: true}).captureBytes(ram))
	cold := vm.captureBytes(ram)
	require.Positive(t, cold)
	require.Less(t, cold, int64(ram)<<20)
	vm.expectedDiffBytes = 4 << 20
	small := vm.captureBytes(ram)
	require.Positive(t, small)
	require.Less(t, small, cold)
	vm.expectedDiffBytes = 64 << 20
	require.Greater(t, vm.captureBytes(ram), cold)
	// Allocation may include delayed allocations beyond the file length.
	vm.expectedDiffBytes = 2 << 30
	require.Equal(t, int64(ram)<<20, vm.captureBytes(ram))
	require.Equal(t, int64(128)<<20, vm.captureBytes(128))
	// A new execution never inherits this scheduling hint.
	require.Equal(t, cold, (&firecrackerInstance{}).captureBytes(ram))
}

func TestSealedCaptureSharesBudgetWithFull(t *testing.T) {
	const limit = 2 << 30
	h := &Handler{checkpointMemoryMax: limit, captureMemory: semaphore.NewWeighted(limit)}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	full, err := h.reserveCapture(ctx, 1<<30)
	require.NoError(t, err)
	var releases []func()
	for _, bytes := range []int64{0, 4 << 20, 8 << 20} {
		vm := &firecrackerInstance{expectedDiffBytes: bytes}
		reservation, err := h.reserveCapture(ctx, vm.captureBytes(1024))
		require.NoError(t, err)
		releases = append(releases, reservation.release)
	}
	require.False(t, h.captureMemory.TryAcquire(1<<30))
	for _, release := range releases {
		release()
		release()
	}
	full.release()
	require.True(t, h.captureMemory.TryAcquire(limit))
	h.captureMemory.Release(limit)
	cancel()
	_, err = h.reserveCapture(ctx, 4096)
	require.ErrorIs(t, err, context.Canceled)
	require.True(t, h.captureMemory.TryAcquire(limit))
	h.captureMemory.Release(limit)
}

func TestSealedCapturePublishCharge(t *testing.T) {
	const limit = 2 << 30
	h := &Handler{checkpointMemoryMax: limit, captureMemory: semaphore.NewWeighted(limit)}
	weight := (&firecrackerInstance{}).captureBytes(1024)
	r, err := h.reserveCapture(t.Context(), weight)
	require.NoError(t, err)
	r.reduceTo(r.held / captureHeadroom)
	require.True(t, h.captureMemory.TryAcquire(limit-weight/captureHeadroom))
	require.False(t, h.captureMemory.TryAcquire(1))
	r.release()
	r.release()
	require.True(t, h.captureMemory.TryAcquire(weight/captureHeadroom))
	h.captureMemory.Release(limit)
}

func TestSealedCapturePacing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := &Handler{checkpointMemoryMax: 2 << 30}
		const weight = 256 << 20
		start := time.Now()
		require.NoError(t, h.paceCapture(t.Context(), weight, 80*time.Millisecond))
		require.Equal(t, start, time.Now(), "first capture does not queue")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		require.ErrorIs(t, h.paceCapture(ctx, weight, time.Second), context.Canceled)
		require.NoError(t, h.paceCapture(t.Context(), weight, time.Second))
		require.Equal(t, 20*time.Millisecond, time.Since(start))

		ctx, cancel = context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		require.ErrorIs(t, h.paceCapture(ctx, weight, time.Second), context.DeadlineExceeded)
		require.Equal(t, 21*time.Millisecond, time.Since(start))

		time.Sleep(time.Second)
		idle := time.Now()
		require.NoError(t, h.paceCapture(t.Context(), weight, time.Second))
		require.NoError(t, h.paceCapture(t.Context(), h.checkpointMemoryMax, time.Second))
		require.NoError(t, (&Handler{}).paceCapture(t.Context(), weight, time.Second))
		require.Equal(t, idle, time.Now())
	})
}

func TestSealedCaptureEstimateAfterSpike(t *testing.T) {
	const ram = 1024 << 20
	var vm firecrackerInstance
	vm.observeDiff(48<<20, ram)
	require.Equal(t, int64(32<<20), vm.expectedDiffBytes)
	require.Equal(t, int64(80<<20), diffWorkspace(48<<20, ram))
	vm.observeDiff(0, ram)
	require.Equal(t, int64(32<<20), vm.expectedDiffBytes)
	vm.observeDiff(4<<20, ram)
	require.Equal(t, int64(4<<20), vm.expectedDiffBytes)
	vm.observeDiff(ram*2, ram)
	require.Equal(t, int64(ram), vm.captureBytes(1024))
}

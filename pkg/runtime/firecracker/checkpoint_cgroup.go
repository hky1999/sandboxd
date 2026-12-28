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
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/containerd/cgroups/v3"
	"github.com/sirupsen/logrus"
	"golang.org/x/sync/semaphore"
)

const (
	firecrackerCheckpointRootCgroup = "/"
	firecrackerCheckpointCgroup     = "/sandboxd-firecracker-checkpoint"
	firecrackerCgroupMountpoint     = "/sys/fs/cgroup"
)

type firecrackerProcessMover func(string, int) error

const (
	captureHeadroom = 8
	helperAllowance = 16 << 20
)

// Allow for preparation overlapping the previous publisher, plus expected
// dirty output. Count local allocation, including unchanged pages that
// the publisher may later omit.
// Linux throttles buffered writes well before memory.max. Target 1/8 of
// the limit for concurrent work, leaving headroom for ongoing writeback.
func (instance *firecrackerInstance) captureBytes(memoryMiB uint32) int64 {
	ram := int64(memoryMiB) << 20
	if instance.bufferedBoot {
		return ram
	}
	return min(ram, captureHeadroom*diffWorkspace(instance.expectedDiffBytes, ram))
}

func diffWorkspace(dirty, ram int64) int64 {
	if dirty <= 0 {
		dirty = helperAllowance
	}
	return 2*helperAllowance + min(dirty, ram)
}

// A single unusually large dirty bitmap need not repeat. Split increases
// between the previous estimate and this sample. A smaller actual capture
// immediately supersedes the estimate. Neither path alters the page set.
func (instance *firecrackerInstance) observeDiff(allocated, ram int64) {
	if allocated <= 0 {
		return
	}
	prior := instance.expectedDiffBytes
	if prior <= 0 {
		prior = helperAllowance
	}
	sample := min(allocated, ram)
	instance.expectedDiffBytes = min(sample, (prior+sample)/2)
}

// A single checkpoint goroutine owns the reservation. Release headroom at
// guest handoff, but keep the estimated Diff workspace until finish returns.
// This provides backpressure when a slow destination accumulates publishers.
type captureReservation struct {
	budget *semaphore.Weighted
	held   int64
}

func (r *captureReservation) reduceTo(bytes int64) {
	if bytes < r.held {
		r.budget.Release(r.held - bytes)
		r.held = bytes
	}
}

func (r *captureReservation) release() { r.reduceTo(0) }

// This is pacing before the pause, not a limit on the dirty bitmap. The
// checkpoint cgroup enforces the hard limit even if every page changed.
func (handler *Handler) reserveCapture(ctx context.Context, weight int64) (*captureReservation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if handler.captureMemory == nil {
		return &captureReservation{}, nil
	}
	if weight <= 0 || weight > handler.checkpointMemoryMax {
		weight = handler.checkpointMemoryMax
	}
	if err := handler.captureMemory.Acquire(ctx, weight); err != nil {
		return nil, err
	}
	return &captureReservation{budget: handler.captureMemory, held: weight}, nil
}

// Stagger captures after preparation, before the guest is quiesced.
// Spread admitted work over the estimated duration of the two helper launches.
// Never hold the lock over a timer, guest flush or VMM operation.
func (handler *Handler) paceCapture(ctx context.Context, weight int64, preparation time.Duration) error {
	limit := handler.checkpointMemoryMax
	if ctx.Err() != nil || limit <= 0 || weight <= 0 || weight >= limit {
		return ctx.Err()
	}
	const horizon = 500 * time.Millisecond
	spacing := time.Duration(float64(min(2*preparation, horizon)) * float64(weight) / float64(limit))
	handler.captureMu.Lock()
	now := time.Now()
	due := handler.nextCapture
	if due.Before(now) {
		due = now
	}
	handler.nextCapture = due.Add(spacing)
	if handler.nextCapture.Sub(now) > horizon {
		handler.nextCapture = now.Add(horizon)
	}
	handler.captureMu.Unlock()
	if delay := time.Until(due); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
		}
	}
	return ctx.Err()
}

// withCheckpointSnapshotMemoryCharge moves the whole paused VMM to its snapshot
// cgroup v2 leaf. Existing guest memory keeps its sandbox charge while new
// snapshot page cache stays outside it, under the optional separate budget.
func (handler *Handler) withCheckpointSnapshotMemoryCharge(
	sandboxCgroup string,
	instance *firecrackerInstance,
	state firecrackerPersistedState,
	snapshot func() error,
) error {
	if cgroups.Mode() != cgroups.Unified {
		return snapshot()
	}
	checkpointCgroup := handler.checkpointCgroup
	if checkpointCgroup == "" {
		checkpointCgroup = firecrackerCheckpointCgroup
	}
	if err := ensureFirecrackerCheckpointCgroup(checkpointCgroup, handler.checkpointMemoryMax); err != nil {
		return err
	}
	return withFirecrackerProcessInCheckpointCgroup(
		sandboxCgroup,
		checkpointCgroup,
		state.PID,
		snapshot,
		attachFirecrackerProcess,
		func() error {
			return handler.stopInstance(instance)
		},
	)
}

// CheckpointCgroupPath identifies the transient checkpoint subtree outside the
// sandbox cgroup root.
func CheckpointCgroupPath() string { return firecrackerCheckpointCgroup }

func ensureFirecrackerCheckpointCgroup(group string, maxBytes int64) error {
	directory := filepath.Join(
		firecrackerCgroupMountpoint,
		strings.TrimPrefix(group, "/"),
	)
	if maxBytes > 0 {
		// A vanished or externally loosened budget must not be bypassed by
		// recreating an unlimited group before moving the paused VMM.
		return verifyCheckpointMemoryLimit(directory, maxBytes)
	}
	if err := os.Mkdir(directory, 0755); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create Firecracker checkpoint cgroup: %w", err)
	}
	return nil
}

func withFirecrackerProcessInCheckpointCgroup(
	sandboxCgroup string,
	checkpointCgroup string,
	pid int,
	snapshot func() error,
	move firecrackerProcessMover,
	terminate func() error,
) error {
	cleanSandboxCgroup := filepath.Clean(sandboxCgroup)
	if sandboxCgroup == "" || cleanSandboxCgroup == firecrackerCheckpointRootCgroup ||
		cleanSandboxCgroup == filepath.Clean(checkpointCgroup) ||
		!filepath.IsAbs(checkpointCgroup) || filepath.Clean(checkpointCgroup) == "/" {
		return fmt.Errorf("Firecracker checkpoint requires a non-root sandbox cgroup")
	}
	started := time.Now()
	if err := move(checkpointCgroup, pid); err != nil {
		return fmt.Errorf("move paused Firecracker VMM to checkpoint cgroup: %w", err)
	}

	movedOut := time.Now()
	snapshotErr := snapshot()
	snapshotted := time.Now()
	if err := move(sandboxCgroup, pid); err != nil {
		moveErr := fmt.Errorf(
			"move paused Firecracker VMM back to sandbox cgroup %s: %w",
			sandboxCgroup,
			err,
		)
		stopErr := terminate()
		if stopErr != nil {
			stopErr = fmt.Errorf(
				"terminate Firecracker VMM after cgroup rollback failure: %w",
				stopErr,
			)
		}
		return errors.Join(snapshotErr, moveErr, stopErr)
	}
	logrus.WithFields(logrus.Fields{
		"pid": pid, "move_out_us": movedOut.Sub(started).Microseconds(),
		"native_snapshot_us": snapshotted.Sub(movedOut).Microseconds(),
		"move_back_us":       time.Since(snapshotted).Microseconds(),
	}).Debug("firecracker: snapshot cgroup phases")
	return snapshotErr
}

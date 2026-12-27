// Copyright (c) 2026 Ant Group Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"context"
	"math"
	"testing"
	"time"

	runtime "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFirecrackerCheckpointHeadroom(t *testing.T) {
	assert.Zero(t, firecrackerCheckpointHeadroom(0))
	assert.Equal(t, minimumFirecrackerCheckpointHeadroom, firecrackerCheckpointHeadroom(64<<20))
	assert.Equal(t, int64(6<<30), firecrackerCheckpointHeadroom(4<<30))
	assert.Equal(t, int64(math.MaxInt64), firecrackerCheckpointHeadroom(math.MaxInt64))
}

func TestAddResourceMemory(t *testing.T) {
	resources := &runtime.LinuxSandboxResources{
		MemoryLimitInBytes:     4 << 30,
		MemorySwapLimitInBytes: 4 << 30,
	}
	addResourceMemory(resources, 6<<30)
	assert.Equal(t, int64(10<<30), resources.MemoryLimitInBytes)
	assert.Equal(t, int64(10<<30), resources.MemorySwapLimitInBytes)

	resources.MemoryLimitInBytes = math.MaxInt64 - 1
	addResourceMemory(resources, 2)
	assert.Equal(t, int64(math.MaxInt64), resources.MemoryLimitInBytes)
}

func TestFirecrackerMemorySlotsSeparateCaptureAndRestore(t *testing.T) {
	service := &sandboxService{}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	acquire := func(checkpoint bool) func() {
		t.Helper()
		release, err := service.acquireFirecrackerMemorySlot(ctx, checkpoint)
		require.NoError(t, err)
		return release
	}
	blocked := func(checkpoint bool) {
		t.Helper()
		wait, stop := context.WithTimeout(ctx, 10*time.Millisecond)
		defer stop()
		_, err := service.acquireFirecrackerMemorySlot(wait, checkpoint)
		require.ErrorIs(t, err, context.DeadlineExceeded)
	}

	capture := acquire(true)
	for range firecrackerRestoreConcurrency - 1 {
		defer acquire(false)()
	}
	restore := acquire(false)
	blocked(true)
	blocked(false)

	capture()
	defer acquire(true)()
	blocked(false)
	restore()
	defer acquire(false)()
	blocked(true)
}

func TestFirecrackerMemorySlotsRejectCanceledContext(t *testing.T) {
	service := &sandboxService{}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, checkpoint := range []bool{true, false} {
		release, err := service.acquireFirecrackerMemorySlot(ctx, checkpoint)
		require.ErrorIs(t, err, context.Canceled)
		require.Nil(t, release)
	}
}

func TestShouldRaiseFirecrackerCheckpointMemoryLimit(t *testing.T) {
	tests := []struct {
		name      string
		live      int64
		wantRaise bool
		wantErr   bool
	}{
		{name: "normal", live: 320 << 20, wantRaise: true},
		{name: "retained expanded", live: 832 << 20},
		{name: "unexpected", live: 576 << 20, wantErr: true},
		{name: "unlimited or invalid", live: 0, wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			raise, err := shouldRaiseFirecrackerCheckpointMemoryLimit(
				320<<20,
				832<<20,
				test.live,
			)
			if test.wantErr {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
			assert.Equal(t, test.wantRaise, raise)
		})
	}
}

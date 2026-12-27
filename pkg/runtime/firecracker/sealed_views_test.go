// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	runtimeapi "github.com/inclusionAI/sandboxd/api/runtime/v1"
	"github.com/inclusionAI/sandboxd/config"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

func TestRetainedCheckpointSlot(t *testing.T) {
	root := t.TempDir()
	slot := uuid.NewString()
	target := filepath.Join(root, "artifacts", slot)
	var h Handler
	p, err := h.RestoreSource(target)
	require.NoError(t, err)
	require.Equal(t, target, p)
	require.NoError(t, h.ValidateCheckpointOutput(target))

	v := &sealedViews{rw: root, ro: t.TempDir(), scope: uuid.NewString()}
	h.views = v
	for _, path := range []string{
		target + "/", target + "/child", root + "//artifacts/" + slot,
		filepath.Join(root, "artifacts", uuid.Nil.String()),
		filepath.Join(root, "artifacts", "G0"),
		filepath.Join(root, "manifests", slot),
		filepath.Join(v.ro, "artifacts", slot),
	} {
		require.Error(t, h.ValidateCheckpointOutput(path))
		_, err := h.RestoreSource(path)
		require.Error(t, err)
	}
	scope := filepath.Join(root, "store-scope")
	require.NoError(t, os.WriteFile(scope, []byte(v.scope), 0600))
	require.NoError(t, h.ValidateCheckpointOutput(target))
	require.NoError(t, os.WriteFile(scope, []byte(uuid.NewString()), 0600))
	require.ErrorContains(t, h.ValidateCheckpointOutput(target), "identity changed")
	require.NoError(t, os.Remove(scope))
	require.NoError(t, os.Symlink(filepath.Join(root, "alias"), scope))
	require.Error(t, h.ValidateCheckpointOutput(target))
}

func TestRetainedCheckpointRequiresHold(t *testing.T) {
	ctx := context.Background()
	require.Error(t, requireSealedRetention(ctx))
	key := "x-checkpoint-retention"
	for _, values := range [][]string{{"none"}, {"execution-v1"}, {"execution-v2", "execution-v2"}} {
		require.Error(t, requireSealedRetention(metadata.NewIncomingContext(ctx, metadata.MD{key: values})))
	}
	require.NoError(t, requireSealedRetention(metadata.NewIncomingContext(ctx, metadata.Pairs(key, "execution-v2"))))
}

func TestSealedExecutionDependencies(t *testing.T) {
	h := Handler{}
	require.Zero(t, h.CheckpointRestoreCapabilities().InputPolicy)
	v := &sealedViews{rw: t.TempDir(), ro: t.TempDir(), scope: uuid.NewString()}
	h.views = v
	require.Equal(t, runtimeapi.CheckpointInputPolicy_CHECKPOINT_INPUT_POLICY_DECLARED_V1, h.CheckpointRestoreCapabilities().InputPolicy)
	origin := uuid.NewString()
	state := firecrackerPersistedState{ID: "vm", Sealed: true}
	for _, step := range []string{"boot", "restore", "next", "stop"} {
		slot := uuid.NewString()
		path := filepath.Join(v.rw, "artifacts", slot)
		require.NoError(t, os.MkdirAll(path, 0700))
		if step == "restore" {
			state.BaseMemoryPath = filepath.Join(v.ro, "artifacts", origin, "memory")
		}
		want := []string{}
		if step == "restore" || step == "next" {
			want = []string{origin}
		}
		c := runtimecore.CheckpointConfig{ID: state.ID, Directory: path, LeaveRunning: step != "stop"}
		require.NoError(t, v.writeDependencies(state, c))
		require.Error(t, v.writeDependencies(state, c), "published receipts cannot be replaced")
		data, err := os.ReadFile(filepath.Join(path, runtimecore.CheckpointDependenciesFile))
		require.NoError(t, err)
		var got runtimecore.CheckpointDependencies
		require.NoError(t, json.Unmarshal(data, &got))
		require.Equal(t, runtimecore.CheckpointDependencies{
			Version: 1, Execution: "vm", Scope: "fs:" + v.scope, Output: slot,
			Retained: want, Released: []string{}, DeferredReclamation: true,
		}, got)
	}
}

func TestRetainedCheckpointConfiguration(t *testing.T) {
	c := config.FirecrackerConfig{CheckpointRWRoot: t.TempDir()}
	require.Error(t, validateSealedConfig(c, config.RuntimeNameFirecracker))
	c.CheckpointRORoot = t.TempDir()
	_, err := newSealedViews(c)
	require.ErrorContains(t, err, "independent read-only client")
}

func TestRetainedStopReplaysOnlyTheReservedPublication(t *testing.T) {
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs("x-checkpoint-retention", "execution-v2"))
	v := &sealedViews{rw: t.TempDir(), ro: t.TempDir(), scope: uuid.NewString()}
	require.NoError(t, os.WriteFile(filepath.Join(v.rw, "store-scope"), []byte(v.scope), 0600))
	dir := filepath.Join(v.rw, "artifacts", uuid.NewString())
	require.NoError(t, os.MkdirAll(dir, 0700))
	files := sealV2ArtifactFixtureMemSize(t, dir, 1<<20)
	state := firecrackerPersistedState{ID: "vm", BundlePath: t.TempDir(), Exited: true, Sealed: true, MemoryMiB: 1}
	local := filepath.Join(state.BundlePath, firecrackerArtifactsDir)
	require.NoError(t, os.MkdirAll(local, 0700))
	instance := &firecrackerInstance{state: state}
	h := &Handler{views: v, instances: map[string]*firecrackerInstance{"vm": instance}}
	c := runtimecore.CheckpointConfig{ID: "vm", Directory: dir}
	require.NoError(t, v.writeDependencies(state, c))
	require.NoError(t, h.setSealedStop(instance, dir))
	reloaded, err := readFirecrackerState(filepath.Join(local, firecrackerStateFilename))
	require.NoError(t, err)
	h.instances["vm"] = &firecrackerInstance{state: reloaded}
	pending, err := h.CheckpointPending("vm")
	require.NoError(t, err)
	require.True(t, pending)
	other := filepath.Join(v.rw, "artifacts", uuid.NewString())
	_, err = h.ValidateCaptureOwner(ctx, "vm", other, true)
	require.Error(t, err)
	require.Error(t, h.CompleteStoppedCheckpoint("vm", other))
	_, err = h.ValidateCaptureOwner(ctx, "vm", dir, false)
	require.Error(t, err)
	managed, err := h.ValidateCaptureOwner(ctx, "vm", dir, true)
	require.NoError(t, err)
	require.True(t, managed)
	require.NoError(t, h.Checkpoint(ctx, c))
	c.LeaveRunning = true
	require.Error(t, h.Checkpoint(ctx, c))
	c.LeaveRunning = false
	require.NoError(t, os.Truncate(files.Memory, 0))
	require.Error(t, h.Checkpoint(ctx, c))
	require.NoError(t, os.Truncate(files.Memory, 1<<20))
	receipt := filepath.Join(dir, runtimecore.CheckpointDependenciesFile)
	require.NoError(t, os.WriteFile(receipt, []byte("{}"), 0600))
	require.ErrorContains(t, h.Checkpoint(ctx, c), "receipt changed")
	require.NoError(t, os.Remove(receipt))
	require.NoError(t, v.writeDependencies(state, c))
	require.NoError(t, h.Checkpoint(ctx, c))
	require.NoError(t, h.CompleteStoppedCheckpoint("vm", dir))
	reloaded, err = readFirecrackerState(filepath.Join(local, firecrackerStateFilename))
	require.NoError(t, err)
	require.Empty(t, reloaded.SealedStop)
}

func TestRetainedWorkspaceCannotChangeOwnership(t *testing.T) {
	storage := t.TempDir()
	h := Handler{sealedScratch: t.TempDir(), views: &sealedViews{scope: uuid.NewString()}}
	token := strings.Repeat("ab", 16)
	record := []byte(h.sealedOwnerRoot() + "\n" + token)
	require.NoError(t, os.WriteFile(filepath.Join(storage, "sealed-owner"), record, 0600))
	dir, err := h.sealedPrivateDir(storage)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(h.sealedScratch, "vm-"+token), dir)
	require.NoError(t, h.cleanSealedScratch(storage))
	require.NoDirExists(t, dir)
	require.NoError(t, os.Mkdir(dir, 0700))
	h.views.scope = uuid.NewString()
	require.Error(t, h.cleanSealedScratch(storage))
	h.views = nil
	require.Error(t, h.cleanSealedScratch(storage))
	require.DirExists(t, dir)
}

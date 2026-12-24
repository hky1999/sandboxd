// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/inclusionAI/sandboxd/config"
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
	for _, values := range [][]string{{"none"}, {"execution-v1", "execution-v1"}} {
		require.Error(t, requireSealedRetention(metadata.NewIncomingContext(ctx, metadata.MD{key: values})))
	}
	require.NoError(t, requireSealedRetention(metadata.NewIncomingContext(ctx, metadata.Pairs(key, "execution-v1"))))
}

func TestRetainedCheckpointConfiguration(t *testing.T) {
	c := config.FirecrackerConfig{CheckpointRWRoot: t.TempDir()}
	require.Error(t, validateSealedConfig(c, config.RuntimeNameFirecracker))
	c.CheckpointRORoot = t.TempDir()
	_, err := newSealedViews(c)
	require.ErrorContains(t, err, "independent read-only client")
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

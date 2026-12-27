// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"github.com/inclusionAI/sandboxd/config"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/metadata"
)

// The store owner assigns immutable slots and holds them for the execution.
// sandboxd only binds its local workspace to the appropriate storage view.
type sealedViews struct {
	rw, ro, scope string
}

func sealedKey(key string) bool {
	id, err := uuid.Parse(key)
	return err == nil && id != uuid.Nil && id.String() == key
}

func sealedScope(root string, readonly bool) (string, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, root, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return "", err
	}
	dir := os.NewFile(uintptr(fd), root)
	defer dir.Close()
	file, err := unix.Openat2(fd, "store-scope", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(file), filepath.Join(root, "store-scope"))
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("invalid checkpoint storage identity file")
	}
	if readonly {
		if err := verifySealedReadOnlyAccess(dir, f); err != nil {
			return "", err
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, 37))
	if err != nil {
		return "", err
	}
	if !sealedKey(string(b)) {
		return "", errors.New("invalid checkpoint storage identity")
	}
	return string(b), nil
}

func newSealedViews(c config.FirecrackerConfig) (*sealedViews, error) {
	if c.CheckpointRWRoot == "" && c.CheckpointRORoot == "" {
		return nil, nil
	}
	v := &sealedViews{rw: c.CheckpointRWRoot, ro: c.CheckpointRORoot}
	reader, err := openReadonlyScratch(v.ro, v.rw)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	scratch := c.SealedCheckpointScratch
	if path, err := filepath.EvalSymlinks(scratch); err != nil || path != scratch {
		return nil, errors.New("publisher scratch must be a canonical path")
	}
	if strings.HasPrefix(scratch+"/", v.rw+"/") || strings.HasPrefix(v.rw+"/", scratch+"/") {
		return nil, errors.New("checkpoint store and publisher scratch must be disjoint")
	}
	var rw, tmp unix.Stat_t
	if err := unix.Stat(v.rw, &rw); err != nil {
		return nil, err
	}
	if err := unix.Stat(scratch, &tmp); err != nil {
		return nil, err
	}
	if rw.Dev != tmp.Dev {
		return nil, errors.New("publisher scratch must use the checkpoint writer mount")
	}
	v.scope, err = sealedScope(v.ro, true)
	if err != nil {
		return nil, err
	}
	return v, v.verify(v.rw)
}

func (v *sealedViews) verify(root string) error {
	key, err := sealedScope(root, root == v.ro)
	if err != nil {
		return err
	}
	if key != v.scope {
		return errors.New("checkpoint storage identity changed")
	}
	return nil
}

func sealedArtifact(root, path string) (string, error) {
	slot := filepath.Base(path)
	if !sealedKey(slot) || path != filepath.Join(root, "artifacts", slot) {
		return "", fmt.Errorf("expected reserved checkpoint artifact under %s", root)
	}
	return slot, nil
}

// RestoreSource redirects even the server's auxiliary reads before it
// validates the checkpoint. It never creates a directory on the reader.
func (h *Handler) RestoreSource(path string) (string, error) {
	v := h.views
	if v == nil {
		return path, nil
	}
	slot, err := sealedArtifact(v.rw, path)
	if err != nil {
		return "", err
	}
	if err := v.verify(v.ro); err != nil {
		return "", err
	}
	return filepath.Join(v.ro, "artifacts", slot), nil
}

func (h *Handler) ValidateCheckpointOutput(path string) error {
	if h.views == nil {
		return nil
	}
	if _, err := sealedArtifact(h.views.rw, path); err != nil {
		return err
	}
	return h.views.verify(h.views.rw)
}

// This is protocol negotiation on the trusted local RPC socket. The owner
// must retain the source before restore, including across ambiguous replies.
func requireSealedRetention(ctx context.Context) error {
	values := metadata.ValueFromIncomingContext(ctx, "x-checkpoint-retention")
	if len(values) != 1 || values[0] != "execution-v2" {
		return errors.New("retained Firecracker checkpoints require execution input retention")
	}
	return nil
}

// The helper publishes from a private parent, so the execution needs no
// reference to its public output. Only the original lazy input stays live.
func (v *sealedViews) dependencies(state firecrackerPersistedState, c runtimecore.CheckpointConfig) ([]byte, error) {
	slot, err := sealedArtifact(v.rw, c.Directory)
	if err != nil {
		return nil, err
	}
	if !state.Sealed || c.ID == "" || state.ID != c.ID {
		return nil, errors.New("invalid sealed execution")
	}
	d := runtimecore.CheckpointDependencies{
		Version: 1, Execution: state.ID, Scope: "fs:" + v.scope, Output: slot,
		Retained: []string{}, Released: []string{}, DeferredReclamation: true,
	}
	if state.BaseMemoryPath != "" {
		source, err := sealedArtifact(v.ro, filepath.Dir(state.BaseMemoryPath))
		if err != nil || source == slot || filepath.Base(state.BaseMemoryPath) != firecrackerCheckpointMemoryName {
			return nil, errors.New("invalid or overlapping sealed restore input")
		}
		if c.LeaveRunning {
			d.Retained = append(d.Retained, source)
		}
	}
	return json.Marshal(d)
}

func (v *sealedViews) writeDependencies(state firecrackerPersistedState, c runtimecore.CheckpointConfig) error {
	data, err := v.dependencies(state, c)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(c.Directory, runtimecore.CheckpointDependenciesFile), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

var _ runtimecore.RetainedCheckpointHandler = (*Handler)(nil)

func (h *Handler) CheckpointPending(id string) (bool, error) {
	if h.views == nil {
		return false, nil
	}
	instance, err := h.lookupInstance(context.Background(), id)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return instance.snapshot().SealedStop != "", nil
}

// The server serializes capture, replay and deletion for this instance.
func (h *Handler) ValidateCaptureOwner(ctx context.Context, id, path string, retry bool) (bool, error) {
	if h.views == nil {
		return false, nil
	}
	if err := requireSealedRetention(ctx); err != nil {
		return false, err
	}
	if err := h.ValidateCheckpointOutput(path); err != nil {
		return false, err
	}
	instance, err := h.lookupInstance(ctx, id)
	if err != nil {
		return false, err
	}
	state := instance.snapshot()
	if retry != (state.SealedStop != "") || (retry && state.SealedStop != path) {
		return false, errors.New("retry the original Firecracker checkpoint reservation")
	}
	_, err = h.views.dependencies(state, runtimecore.CheckpointConfig{ID: id, Directory: path})
	return err == nil, err
}

func (h *Handler) setSealedStop(instance *firecrackerInstance, path string) error {
	instance.mu.Lock()
	old := instance.state.SealedStop
	instance.state.SealedStop = path
	instance.mu.Unlock()
	if err := h.persistInstance(instance); err != nil {
		instance.mu.Lock()
		instance.state.SealedStop = old
		instance.mu.Unlock()
		return err
	}
	return nil
}

func (h *Handler) CompleteStoppedCheckpoint(id, path string) error {
	instance, err := h.lookupInstance(context.Background(), id)
	if err != nil {
		return err
	}
	state := instance.snapshot()
	if !state.Exited || path == "" || state.SealedStop != path {
		return errors.New("Firecracker stopping checkpoint reservation changed")
	}
	return h.setSealedStop(instance, "")
}

// Resume only the stop and outer synchronization, never the KVM capture.
func (h *Handler) replaySealedStop(ctx context.Context, instance *firecrackerInstance, state firecrackerPersistedState, c runtimecore.CheckpointConfig) error {
	if h.views == nil || c.LeaveRunning || c.Directory != state.SealedStop {
		return errors.New("different Firecracker stopping checkpoint")
	}
	if err := requireSealedRetention(ctx); err != nil {
		return err
	}
	expected, err := h.views.dependencies(state, c)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(c.Directory, runtimecore.CheckpointDependenciesFile), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	got, err := io.ReadAll(io.LimitReader(f, int64(len(expected)+1)))
	if err != nil || !bytes.Equal(got, expected) {
		return errors.New("Firecracker stopping checkpoint receipt changed")
	}
	a, err := openFirecrackerCheckpoint(c.Directory)
	if err != nil {
		return err
	}
	if a.Manifest == nil || a.Manifest.MemorySize != int64(state.MemoryMiB)<<20 ||
		(a.Manifest.DAXRoot == nil) != (state.DAXRoot == nil) ||
		(state.DAXRoot != nil && *a.Manifest.DAXRoot != *state.DAXRoot) {
		return errors.New("invalid Firecracker stopping checkpoint")
	}
	if err := h.digestCache.verifyFirecrackerCheckpointDigests(ctx, a); err != nil {
		return err
	}
	if state.Exited {
		return nil
	}
	return h.finishCheckpointedSandbox(ctx, instance)
}

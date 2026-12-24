// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"github.com/inclusionAI/sandboxd/config"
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
	if len(values) != 1 || values[0] != "execution-v1" {
		return errors.New("retained Firecracker checkpoints require execution input retention")
	}
	return nil
}

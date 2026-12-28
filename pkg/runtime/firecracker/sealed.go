// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/inclusionAI/sandboxd/config"
	"github.com/inclusionAI/sandboxd/internal/firecrackerproto"
	runtimecore "github.com/inclusionAI/sandboxd/pkg/runtime"
	"github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

//go:embed sealed_bridge.py
var sealedBridge string

func validateSealedConfig(c config.FirecrackerConfig, runtimeName string) error {
	if c.SealedCheckpointHelper == "" && c.SealedCheckpointScratch == "" && c.SealedCheckpointReadonlyScratch == "" && c.CheckpointRWRoot == "" && c.CheckpointRORoot == "" {
		return nil
	}
	if runtimeName != config.RuntimeNameFirecracker || c.WritableIOEngine != "Async" || c.WritableCacheType != "Writeback" || c.CheckpointMode != firecrackerCheckpointModeIncremental {
		return errors.New("sealed checkpoints require hardware Firecracker, Async, Writeback and incremental checkpoint mode")
	}
	paths := []string{c.SealedCheckpointHelper, c.SealedCheckpointScratch}
	if c.CheckpointRWRoot != "" || c.CheckpointRORoot != "" {
		if c.SealedCheckpointReadonlyScratch != "" {
			return errors.New("retained checkpoint roots cannot use private read-only pins")
		}
		paths = append(paths, c.CheckpointRWRoot, c.CheckpointRORoot)
	}
	if c.SealedCheckpointReadonlyScratch != "" {
		paths = append(paths, c.SealedCheckpointReadonlyScratch)
	}
	for _, p := range paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return fmt.Errorf("expected absolute sealed checkpoint path, got %q", p)
		}
	}
	file, err := os.Stat(c.SealedCheckpointHelper)
	if err != nil {
		return err
	}
	if !file.Mode().IsRegular() {
		return errors.New("invalid sealed checkpoint helper")
	}
	info, err := os.Lstat(c.SealedCheckpointScratch)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("sealed_checkpoint_scratch must be a private directory (0700)")
	}
	if c.SealedCheckpointReadonlyScratch != "" {
		f, err := openReadonlyScratch(c.SealedCheckpointReadonlyScratch, c.SealedCheckpointScratch)
		if err != nil {
			return err
		}
		return f.Close()
	}
	return nil
}

// The publisher can clone a full memory file without reading it only on
// the capture filesystem. Probe a regular file in the same private XFS
// directory. Missing alignment information keeps buffered capture.
func (h *Handler) directSealedFull(storage string) bool {
	var target unix.Stat_t
	if unix.Stat(h.sealedScratch, &target) != nil {
		return false
	}
	var probe unix.Statx_t
	path := filepath.Join(storage, "sealed", "epochs")
	if unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, unix.STATX_DIOALIGN, &probe) != nil ||
		probe.Mask&unix.STATX_DIOALIGN == 0 ||
		unix.Mkdev(probe.Dev_major, probe.Dev_minor) != target.Dev {
		return false
	}
	return directFullAligned(probe.Dio_mem_align, probe.Dio_offset_align)
}

func directFullAligned(memory, offset uint32) bool {
	// Guest addresses, lengths and sparse runs are all page aligned.
	const page = 4096
	return memory != 0 && offset != 0 && page%memory == 0 && page%offset == 0
}

func sealedVMMEnv(enabled, directFull bool) []string {
	env := []string{}
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "FC_SEALED_BLOCK_PATH=") && !strings.HasPrefix(v, "FC_SEALED_FULL_DIRECT=") {
			env = append(env, v)
		}
	}
	if enabled {
		env = append(env, "FC_SEALED_BLOCK_PATH="+firecrackerCheckpointOverlayName)
		if directFull {
			env = append(env, "FC_SEALED_FULL_DIRECT=1")
		}
	}
	return env
}

// The old VMM silently ignores FC_SEALED_BLOCK_PATH. Verify the control mmap
// before releasing any guest vCPU; pathname alone cannot prove file identity.
func verifySealedMapping(pid int, path string) error {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return err
	}
	return verifySealedFileMapping(pid, &st, "rw-s", "drive control file")
}

// Check the actual mapping before any guest vCPU resumes. Separate JuiceFS
// clients have different device IDs even when the remote inode is identical.
func verifySealedFileMapping(pid int, st *unix.Stat_t, perms, purpose string) error {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[1] != perms || fields[2] != "00000000" {
			continue
		}
		var major, minor uint32
		if _, err := fmt.Sscanf(fields[3], "%x:%x", &major, &minor); err != nil {
			continue
		}
		ino, err := strconv.ParseUint(fields[4], 10, 64)
		if err == nil && ino == st.Ino && unix.Mkdev(major, minor) == uint64(st.Dev) {
			return nil
		}
	}
	return fmt.Errorf("restored VMM has not mapped the expected sealed %s", purpose)
}

func (h *Handler) sealedOwnerRoot() string {
	if h.views != nil {
		return h.sealedScratch + "\x00" + h.views.scope
	}
	return h.sealedScratch
}

func (h *Handler) sealedPrivateDir(storage string) (string, error) {
	data, err := os.ReadFile(filepath.Join(storage, "sealed-owner"))
	if err != nil {
		return "", err
	}
	// Never take a removal path from a caller-owned checkpoint or from VM state.
	root, token, ok := strings.Cut(string(data), "\n")
	b, err := hex.DecodeString(token)
	if !ok || root != h.sealedOwnerRoot() || h.sealedScratch == "" || err != nil || len(b) != 16 {
		return "", errors.New("invalid sealed owner or changed shared scratch root")
	}
	return filepath.Join(h.sealedScratch, "vm-"+token), nil
}

func (h *Handler) cleanSealedScratch(storage string) error {
	dir, err := h.sealedPrivateDir(storage)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// A fresh boot or retained restore does not allocate shared scratch.
	// RemoveAll may issue an unlink even when the path does not exist.
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return os.RemoveAll(dir)
}

func (h *Handler) sealedBridgeCall(ctx context.Context, action, storage, dir string) (string, error) {
	if h.sealedHelper == "" {
		return "", errors.New("sealed checkpoint helper is required for this running VM")
	}
	scratch, err := h.sealedPrivateDir(storage)
	if err != nil {
		return "", err
	}
	path, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", err
	}
	var rw, ro, scope string
	root := h.sealedScratch
	if h.views != nil {
		rw, ro, scope = h.views.rw, h.views.ro, h.views.scope
	} else {
		root, err = filepath.EvalSymlinks(root)
		if err != nil {
			return "", err
		}
	}
	if path == root || strings.HasPrefix(path, root+"/") || strings.HasPrefix(root, path+"/") {
		return "", errors.New("checkpoint directory overlaps private sealed storage")
	}
	cmd := exec.CommandContext(ctx, "python3", "-I", "-B", "-c", sealedBridge, h.sealedHelper, action, filepath.Join(storage, "sealed"), scratch, path, rw, ro, scope)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("sealed checkpoint %s: %w: %s", action, err, out)
	}
	return strings.TrimSpace(string(out)), nil
}

func (h *Handler) reserveSealedStorage(storage string) error {
	var fs unix.Statfs_t
	if err := unix.Statfs(storage, &fs); err != nil {
		return err
	}
	if fs.Type != unix.XFS_SUPER_MAGIC {
		return errors.New("sealed live storage requires node-local XFS")
	}
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(storage, "sealed-owner"), []byte(h.sealedOwnerRoot()+"\n"+hex.EncodeToString(token[:])), 0600)
}

// The freshly formatted ext4 image is the immutable lower. Guest writes
// must enter the first upper from the first instruction of the boot.
func (h *Handler) bootSealed(ctx context.Context, storage, stateDir string) error {
	if err := h.reserveSealedStorage(storage); err != nil {
		return err
	}
	if _, err := h.sealedBridgeCall(ctx, "boot", storage, storage); err != nil {
		return err
	}
	_, err := linkSealedLayers(storage, stateDir)
	return err
}

func (h *Handler) instantiateSealed(ctx context.Context, a *firecrackerCheckpointArtifact, storage, stateDir string, diskLimit uint64) (firecrackerCheckpointFiles, int64, error) {
	files := a.Files
	disk, err := os.Stat(files.Overlay)
	if err != nil {
		return files, 0, err
	}
	if disk.Size() <= 0 || uint64(disk.Size()) > diskLimit {
		return files, 0, fmt.Errorf("sealed checkpoint disk size %d exceeds target disk budget %d or is empty", disk.Size(), diskLimit)
	}
	if err := h.digestCache.verifyFirecrackerCheckpointDigests(ctx, a); err != nil {
		return files, 0, err
	}
	if err := checkRestoredMemorySize(a.Manifest.MemorySize); err != nil {
		return files, 0, err
	}
	if err := h.reserveSealedStorage(storage); err != nil {
		return files, 0, err
	}
	if _, err := h.sealedBridgeCall(ctx, "init", storage, filepath.Dir(files.State)); err != nil {
		return files, 0, err
	}
	files, err = h.linkSealedFiles(files, storage, stateDir)
	return files, a.Manifest.MemorySize, err
}

func (h *Handler) linkSealedFiles(files firecrackerCheckpointFiles, storage, stateDir string) (firecrackerCheckpointFiles, error) {
	if h.views != nil {
		// The execution's reference protects the original read-only paths.
		overlay, err := linkSealedLayers(storage, stateDir)
		files.Overlay = overlay
		return files, err
	}
	private, err := h.sealedPrivateDir(storage)
	if err != nil {
		return files, err
	}
	// The public names can be retired after init. Both restore modes use
	// the private state and record the writable memory pin as their base.
	files.State = filepath.Join(private, "base", firecrackerCheckpointStateName)
	files.Memory = filepath.Join(private, "base", firecrackerCheckpointMemoryName)
	files.Overlay, err = linkSealedLayers(storage, stateDir)
	return files, err
}

func linkSealedLayers(storage, stateDir string) (string, error) {
	for _, name := range []string{"epochs", "lower", "upper.2", "upper.3", "merged.0", "merged.1"} {
		if err := os.Symlink(filepath.Join(storage, "sealed", name), filepath.Join(stateDir, name)); err != nil {
			return "", err
		}
	}
	overlay := filepath.Join(storage, firecrackerCheckpointOverlayName)
	return overlay, os.Symlink(filepath.Join(storage, "sealed", firecrackerCheckpointOverlayName), overlay)
}

// Map only the header. The reference worker and the VMM use aligned atomic
// u32 words for active generation, committed merge, and sticky drive failure.
func sealedHeader(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() < 4096 {
		return nil, errors.New("truncated sealed control header")
	}
	return unix.Mmap(int(f.Fd()), 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
}

func sealedWord(header []byte, offset int) *uint32 {
	return (*uint32)(unsafe.Pointer(&header[offset]))
}

func cutSealed(header []byte, g uint32) error {
	load := func(offset int) uint32 { return atomic.LoadUint32(sealedWord(header, offset)) }
	if g == 0 || g == ^uint32(0) || load(4) != g-1 || load(8) != 0 ||
		load(12) != 1 || load(16) != g || load(20) != g || load(24) != g ||
		!atomic.CompareAndSwapUint32(sealedWord(header, 0), g, g+1) {
		return errors.New("sealed checkpoint generation or device error at disk cut")
	}
	return nil
}

func (api *firecrackerAPI) createSealedSnapshot(ctx context.Context, local string, hdr []byte, generation uint32, snapshotType string, memoryMiB uint32) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if atomic.LoadUint32(sealedWord(hdr, 16)) != generation {
		return errors.New("paused VMM did not acknowledge the sealed generation")
	}
	atomic.StoreUint32(sealedWord(hdr, 16), 0)
	atomic.StoreUint32(sealedWord(hdr, 20), generation)
	memory := filepath.Join(local, "memory")
	err := api.createSnapshotNative(ctx, filepath.Join(local, "vmstate"), memory, "", snapshotType)
	if err == nil {
		// A fresh Full has no parent against which the helper can verify
		// the logical file size. Never advance from a partial capture.
		info, statErr := os.Lstat(memory)
		if statErr != nil {
			return statErr
		}
		if !info.Mode().IsRegular() || info.Size() != int64(memoryMiB)<<20 {
			return errors.New("sealed memory capture does not match the VM")
		}
	}
	if err == nil {
		// Commit the matching disk epoch before reporting cancellation so
		// the next prepare can finish the pending generation.
		err = cutSealed(hdr, generation)
	}
	return errors.Join(err, ctx.Err())
}

func (h *Handler) checkpointSealed(ctx context.Context, c runtimecore.CheckpointConfig, instance *firecrackerInstance, state firecrackerPersistedState, api *firecrackerAPI) (retErr error) {
	if h.views != nil {
		if err := requireSealedRetention(ctx); err != nil {
			return err
		}
		if err := h.ValidateCheckpointOutput(c.Directory); err != nil {
			return err
		}
	}
	if err := checkFirecrackerCheckpointDirVacant(c.Directory); err != nil {
		return err
	}
	compat, err := h.buildCheckpointCompat(state.Vcpus, false)
	if err != nil {
		return err
	}
	storage := filepath.Dir(state.OverlayPath)
	hdr, err := sealedHeader(filepath.Join(storage, "sealed", "epochs"))
	if err != nil {
		return err
	}
	defer unix.Munmap(hdr)
	started := time.Now()
	weight := instance.captureBytes(state.MemoryMiB)
	reservation, err := h.reserveCapture(ctx, weight)
	if err != nil {
		return err
	}
	defer reservation.release()
	admitted := time.Now()
	prepared, err := h.sealedBridgeCall(ctx, "prepare", storage, c.Directory)
	if err != nil {
		return err
	}
	gen, snapshotType, ok := strings.Cut(prepared, " ")
	g, err := strconv.ParseUint(gen, 10, 32)
	if err != nil || !ok || g == 0 || (snapshotType != firecrackerSnapshotTypeDiff && snapshotType != firecrackerSnapshotTypeFull) {
		return fmt.Errorf("invalid sealed checkpoint preparation %q", prepared)
	}
	if c.SnapshotType != "" && c.SnapshotType != snapshotType {
		return fmt.Errorf("sealed drive requires a %s snapshot for this generation, got %q", snapshotType, c.SnapshotType)
	}
	local := filepath.Join(storage, "sealed", "capture-"+gen)
	preparedAt := time.Now()
	// Prepare direct writes while earlier dumps use the disk. Recheck after
	// recovery too. Never upgrade a partial reservation in place, which
	// could deadlock other upgrades.
	if snapshotType == firecrackerSnapshotTypeFull && weight < int64(state.MemoryMiB)<<20 {
		reservation.release()
		weight = int64(state.MemoryMiB) << 20
		reservation, err = h.reserveCapture(ctx, weight)
		if err != nil {
			return err
		}
		defer reservation.release()
	}
	if err := h.paceCapture(ctx, weight, preparedAt.Sub(admitted)); err != nil {
		return err
	}
	flushing := time.Now()
	h.prepareGuestCheckpoint(ctx, state)
	atomic.StoreUint32(sealedWord(hdr, 16), 0)
	pausing := time.Now()
	if err := api.pause(ctx); err != nil {
		return err
	}
	paused := time.Now()
	// Preserve the guest checkpoint FIFO's exactly-once release semantics.
	released := false
	defer func() {
		if retErr == nil || released || errors.Is(retErr, runtimecore.ErrCheckpointSourceStopPending) {
			return
		}
		if running, err := state.vmm(h.binary).running(); err != nil || !running {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), firecrackerAgentTimeout)
		defer cancel()
		if err := api.resume(cleanup); err != nil {
			retErr = errors.Join(retErr, err)
			return
		}
		retErr = errors.Join(retErr, releaseSealedGuest(cleanup, state, "error"))
	}()
	var native time.Duration
	if err := h.withCheckpointSnapshotMemoryCharge(c.CgroupPath, instance, state, func() error {
		start := time.Now()
		err := api.createSealedSnapshot(ctx, local, hdr, uint32(g), snapshotType, state.MemoryMiB)
		native = time.Since(start)
		return err
	}); err != nil {
		return err
	}
	captured := time.Now()
	if c.LeaveRunning {
		if err := api.resume(ctx); err != nil {
			return err
		}
		released = true
		if err := releaseSealedGuest(ctx, state, "resume"); err != nil {
			return err
		}
	}
	// Wake the existing writer immediately after handoff. The publisher
	// still verifies the result on the original descriptors before use.
	const syncRequest = 28 // SYNC_REQUEST in the sealed writer protocol.
	atomic.StoreUint32(sealedWord(hdr, syncRequest), uint32(g))
	if snapshotType == firecrackerSnapshotTypeFull {
		reservation.release()
	}
	handedOff := time.Now()
	instance.bufferedBoot = false
	var allocated int64
	if snapshotType == firecrackerSnapshotTypeDiff {
		// Charge the current publisher for this capture, independently of
		// the prediction for the next one. Never block to grow a reservation.
		ram := int64(state.MemoryMiB) << 20
		keep := weight / captureHeadroom
		var info unix.Stat_t
		if err := unix.Lstat(filepath.Join(local, "memory"), &info); err == nil {
			allocated = info.Blocks * 512
			keep = min(ram/captureHeadroom, diffWorkspace(allocated, ram))
			instance.observeDiff(allocated, ram)
		}
		reservation.reduceTo(keep)
	}
	if _, err := h.sealedBridgeCall(ctx, "finish", storage, c.Directory); err != nil {
		return err
	}
	reservation.release()
	out := firecrackerCheckpointFiles{
		State:   filepath.Join(c.Directory, firecrackerCheckpointStateName),
		Memory:  filepath.Join(c.Directory, firecrackerCheckpointMemoryName),
		Overlay: filepath.Join(c.Directory, firecrackerCheckpointOverlayName),
	}
	manifest := &firecrackerCheckpointManifest{
		DAXRoot:      state.DAXRoot,
		SnapshotType: snapshotType,
		MemorySize:   int64(state.MemoryMiB) << 20,
		Compat:       compat,
	}
	if h.views != nil {
		if err := h.views.writeDependencies(state, c); err != nil {
			return err
		}
	}
	if err := finalizeFirecrackerCheckpointV2(ctx, out, manifest); err != nil {
		return err
	}
	logrus.Infof("firecracker: sealed checkpoint %s type=%s live=%t charge=%d allocation=%d native=%s prepare=%s wait=%s flush=%s pause=%s capture=%s handoff=%s publish=%s",
		c.ID, snapshotType, c.LeaveRunning, weight, allocated, native, preparedAt.Sub(admitted), admitted.Sub(started)+flushing.Sub(preparedAt), pausing.Sub(flushing),
		paused.Sub(pausing), captured.Sub(paused), handedOff.Sub(captured), time.Since(handedOff))
	if !c.LeaveRunning {
		if h.views != nil {
			if err := h.setSealedStop(instance, c.Directory); err != nil {
				return err
			}
		}
		return h.finishCheckpointedSandbox(ctx, instance)
	}
	return nil
}

func releaseSealedGuest(ctx context.Context, state firecrackerPersistedState, outcome string) error {
	return requestFirecrackerAgent(ctx, state.VsockPath, firecrackerproto.MessageCheckpoint, firecrackerproto.CheckpointRequest{Outcome: outcome, HostTimeUnixNano: time.Now().UnixNano()})
}

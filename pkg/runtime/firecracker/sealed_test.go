// SPDX-License-Identifier: Apache-2.0

package firecracker

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Overlayfs may report its own st_dev while /proc/maps reports the backing
// device. Use a real single-device mapping even in containerized test runs.
func sealedMappingFixture(t *testing.T) *os.File {
	t.Helper()
	fd, err := unix.MemfdCreate("sealed-mapping", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(fd), fmt.Sprintf("/proc/self/fd/%d", fd))
	t.Cleanup(func() { f.Close() })
	if err := f.Truncate(4096); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestSealedCaptureRequiresVMMMappingAndHealthyGeneration(t *testing.T) {
	path := sealedMappingFixture(t).Name()
	// File existence is insufficient if the installed VMM ignored the feature.
	if verifySealedMapping(os.Getpid(), path) == nil {
		t.Fatal("accepted unmapped table")
	}
	header, err := sealedHeader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(header)
	if err := verifySealedMapping(os.Getpid(), path); err != nil {
		t.Fatal(err)
	}
	header[0] = 1
	if cutSealed(header, 1) == nil {
		t.Fatal("cut without a claimed drive and matching writer")
	}
	header[12], header[16], header[20], header[24] = 1, 1, 1, 1
	if err := cutSealed(header, 1); err != nil {
		t.Fatal(err)
	}
	if cutSealed(header, 1) == nil || cutSealed(header, 2) == nil {
		t.Fatal("cut a stale or unmerged generation")
	}
	header[4] = 1
	header[16], header[20], header[24] = 2, 2, 2
	header[8] = 1
	if cutSealed(header, 2) == nil || header[0] != 2 {
		t.Fatal("cut a failed device")
	}
}

func TestSealedDeleteUsesAttemptReceipt(t *testing.T) {
	root := t.TempDir()
	local := t.TempDir()
	h := Handler{sealedScratch: root}
	token := strings.Repeat("ab", 16)
	private := filepath.Join(root, "vm-"+token)
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"/elsewhere\n" + token, root + "\n../other", root + "\n"} {
		if err := os.WriteFile(filepath.Join(local, "sealed-owner"), []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		if h.cleanSealedScratch(local) == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	if err := os.WriteFile(filepath.Join(local, "sealed-owner"), []byte(root+"\n"+token), 0600); err != nil {
		t.Fatal(err)
	}
	if err := h.cleanSealedScratch(local); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(private); !os.IsNotExist(err) {
		t.Fatal("private parent survived deletion")
	}
	if err := h.cleanSealedScratch(local); err != nil {
		t.Fatal(err)
	}
}

func TestSealedVMMEnvironmentIsPerRestore(t *testing.T) {
	t.Setenv("FC_SEALED_BLOCK_PATH", "inherited-by-mistake")
	t.Setenv("FC_SEALED_FULL_DIRECT", "1")
	for _, enabled := range []bool{false, true} {
		env := sealedVMMEnv(enabled, false)
		if slices.Contains(env, "FC_SEALED_FULL_DIRECT=1") || slices.Contains(sealedVMMEnv(enabled, true), "FC_SEALED_FULL_DIRECT=1") != enabled {
			t.Fatal("incorrect Full I/O policy")
		}
		if slices.Contains(env, "FC_SEALED_BLOCK_PATH=inherited-by-mistake") || slices.Contains(env, "FC_SEALED_BLOCK_PATH=overlay.ext4") != enabled {
			t.Fatal("incorrect drive activation")
		}
	}
}

func TestSealedCaptureDirectAlignment(t *testing.T) {
	for _, tc := range []struct {
		mem, off uint32
		ok       bool
	}{
		{0, 512, false}, {512, 0, false}, {512, 512, true}, {4096, 512, true}, {4096, 4096, true}, {8192, 512, false}, {512, 8192, false}, {512, 3000, false},
	} {
		if directFullAligned(tc.mem, tc.off) != tc.ok {
			t.Errorf("alignment %d/%d", tc.mem, tc.off)
		}
	}
}

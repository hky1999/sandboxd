# SPDX-License-Identifier: Apache-2.0
"""Host-side adapter to the matching Firecracker sealed-block coordinator."""
import fcntl
import hashlib
import json
import mmap
import os
from pathlib import Path
import runpy
import shutil
import sys
from types import SimpleNamespace
import uuid

cp = SimpleNamespace(**{k: v for k, v in runpy.run_path(sys.argv[1]).items() if not k.startswith("__")})
action, work, scratch, directory = sys.argv[2], *map(Path, sys.argv[3:6])
rw, ro, scope = sys.argv[6:9]
disk = "overlay.ext4"
seed = work.parent / "boot.ext4"


def identity(path):
    # The two clients expose the same remote inode numbers, but different
    # device IDs. Never scan the disk or RAM just to bind the two views.
    if path.resolve(strict=True) != path:
        raise ValueError("non-canonical retained checkpoint")
    files = {}
    dev = path.stat().st_dev
    for name in (disk, "memory", "vmstate", "manifest.json"):
        member = path / name
        size = cp.member_size(member)
        st = member.lstat()
        if st.st_dev != dev or not st.st_ino:
            raise ValueError("unexpected checkpoint component mount")
        files[name] = [st.st_ino, size]
    if files["manifest.json"][1] > 1 << 20:
        raise ValueError("oversized checkpoint manifest")
    digest = hashlib.sha256((path / "manifest.json").read_bytes()).hexdigest()
    return [scope, path.name, files, digest]


def publishing_parent(state):
    read = Path(state["parent"])
    if not scope or read.parent != Path(ro) / "artifacts" or str(uuid.UUID(read.name)) != read.name:
        raise ValueError("invalid retained checkpoint slot")
    copy = Path(rw) / "artifacts" / read.name
    if identity(copy) != state["source"]:
        raise ValueError("retained checkpoint copy source changed")
    return str(copy)


def bootstrap(memory):
    # The first native Full dump replaces all RAM. Give the compositor a
    # sparse zero base and the original mkfs sectors on the publisher mount.
    # Rebuild a partial bootstrap on retry without modifying the local lower.
    base = scratch / "boot"
    base.mkdir(mode=0o700, exist_ok=True)
    cp.resize(base / "memory", cp.member_size(memory))
    cp.resize(base / disk, cp.member_size(seed))
    with seed.open("rb") as src, (base / disk).open("r+b") as dst:
        for offset, length in cp.data_ranges(seed):
            src.seek(offset)
            dst.seek(offset)
            while length:
                data = src.read(min(length, 1 << 20))
                if not data:
                    raise OSError("short read of formatted disk")
                dst.write(data)
                length -= len(data)
        dst.flush()
        os.fsync(dst.fileno())


def finish(words, state):
    pending = state["pending"]
    g = pending["generation"]
    if words.get(0) != g + 1:
        raise RuntimeError("sealed capture has no confirmed disk cut")
    if g == 1 and seed.exists():
        cp.verify_writers(work, words, g)
        scratch.mkdir(mode=0o700, exist_ok=True)
        if not Path(pending["target"]).exists():
            bootstrap(work / "capture-1" / "memory")
    elif g == 1 and "source" in state:
        # Only publication uses the writer view. The VMM's lower symlink
        # and private memory mapping keep referring to the retained reader.
        state["parent"] = publishing_parent(state)
        scratch.mkdir(mode=0o700, exist_ok=True)
    cp.finish(work, words, state)


# Serialized in Go while the daemon is alive. Also fence any old child
# exiting after daemon restart before reusing a generation or a file slot.
lock = (work.parent / "sealed.lock").open("a+b")
fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
if action == "boot":
    (work.parent / disk).rename(seed)
    size = cp.member_size(seed)
    if size % cp.SECTOR:
        raise ValueError("unaligned boot disk")
    work.mkdir(mode=0o700)
    cp.init_workspace(work, seed, scratch / "boot", size)
elif action == "init" and scope:
    source = identity(directory)
    cp.init(work, directory / disk, directory)
    cp.save_state(work, {"parent": str(directory), "generation": 0, "source": source})
elif action == "init":
    scratch.mkdir(mode=0o700)
    base = scratch / "base"
    base.mkdir()
    # Pin the caller's immutable v2 components without reading their contents.
    for name in (disk, "memory", "vmstate"):
        os.link(directory / name, base / name)
    cp.init(work, base / disk, base)
elif action == "prepare":
    if scratch.parent.stat().st_dev != directory.stat().st_dev:
        raise ValueError("checkpoint and publisher scratch must use the same mount")
    with (work / "epochs").open("r+b") as f, mmap.mmap(f.fileno(), 0) as mm:
        words = cp.Words(mm)
        state = json.loads((work / "state.json").read_text())
        if "pending" in state and not cp.recover_preparation(work, words, state):
            # A resumed, sealed job can be retried after loss of its RPC/output.
            # A pre-cut pending job may have consumed RAM dirty bits; fail closed.
            finish(words, state)
            state = json.loads((work / "state.json").read_text())
        g = state["generation"] + 1
        if g == 1 and "source" in state:
            publishing_parent(state)  # reject a mismatch before the VM pauses
        if (
            g >= cp.SYNC_FAILED
            or (words.get(0), words.get(4), words.get(8), words.get(12)) != (g, g - 1, 0, 1)
            or words.get(cp.SYNC_PROTOCOL) != 1
            or (words.get(cp.SUBMITTED), words.get(cp.VERIFIED)) != (g - 1, g - 1)
        ):
            raise RuntimeError("invalid sealed generation or previous device failure")
        if g == 2 and seed.exists() and (scratch / "boot").exists():
            shutil.rmtree(scratch / "boot")
        if g > 2:
            retired = scratch / str(g - 2)
            if retired.exists():
                shutil.rmtree(retired)
        sectors = words.sectors()
        cp.resize(work / cp.UPPERS[g % 3], sectors * cp.SECTOR)
        bank = cp.HEADER + (g % 2) * sectors
        for off in range(0, sectors, 1 << 20):
            length = min(sectors - off, 1 << 20)
            mm[bank + off:bank + off + length] = bytes(length)
        capture = work / f"capture-{g}"
        # A terminated prepare may leave its empty directory before its
        # journal rename. Reuse only that empty, uncommitted directory.
        capture.mkdir(exist_ok=True)
        if any(capture.iterdir()):
            raise RuntimeError("unexpected contents in uncommitted capture")
        full = g == 1 and seed.exists()
        state["pending"] = {
            "full_memory": full,
            "generation": g,
            "target": str(scratch / str(g)),
            "id": str(uuid.uuid4()),
            "phase": "preparing",
        }
        cp.save_state(work, state)
        print(g, "Full" if full else "Diff")
elif action == "finish":
    with (work / "epochs").open("r+b") as f, mmap.mmap(f.fileno(), 0) as mm:
        state = json.loads((work / "state.json").read_text())
        finish(cp.Words(mm), state)
        parent = Path(state["pending"]["target"])
    # Distinct inodes keep cleanup and writes to exported generations isolated
    # from B's private publishing parent. The Go caller writes the v2 manifest last.
    for name in (disk, "memory", "vmstate"):
        with (parent / name).open("rb") as src, (directory / name).open("xb") as dst:
            cp.clone_range(src, dst, 0, 0, os.fstat(src.fileno()).st_size)
else:
    raise ValueError(action)

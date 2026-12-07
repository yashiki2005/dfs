from __future__ import annotations

import errno
import hashlib
import os
import stat
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import pytest

from dfs import cli_main, simple_cli
from dfs.lazy_mount import (
    LazyChunkCache,
    LazyChunkFetcher,
    LazyTreeFuse,
    parse_byte_size,
)


def _hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def test_parse_byte_size():
    assert parse_byte_size("0") == 0
    assert parse_byte_size(0) == 0
    assert parse_byte_size("1024") == 1024
    assert parse_byte_size("512K") == 512 * 1024
    assert parse_byte_size("2M") == 2 * 1024**2
    assert parse_byte_size("2G") == 2 * 1024**3
    assert parse_byte_size("1.5GiB") == int(1.5 * 1024**3)
    assert parse_byte_size("10MB") == 10 * 1000**2

    with pytest.raises(ValueError):
        parse_byte_size("-1")
    with pytest.raises(ValueError):
        parse_byte_size("10XB")
    with pytest.raises(ValueError):
        parse_byte_size("abc")


def test_lazy_chunk_cache_lru_eviction(tmp_path: Path):
    cache_dir = tmp_path / "cache"
    cache = LazyChunkCache(cache_dir, max_bytes=10, memory_max_bytes=5)

    k1, k2, k3 = _hex("c1"), _hex("c2"), _hex("c3")
    cache.put(k1, b"aaaaa")  # 5B
    time.sleep(0.01)
    cache.put(k2, b"bbbbb")  # 5B -> total 10B
    assert cache.disk_bytes == 10
    assert cache.get(k1) == b"aaaaa"  # k1 becomes MRU in mem & disk

    time.sleep(0.01)
    cache.put(k3, b"ccccc")  # evicts k2 (LRU on disk)
    assert cache.disk_bytes <= 10
    assert cache.has(k1)
    assert not cache.has(k2)
    assert cache.has(k3)

    # Re-open cache from disk with smaller limit -> evicts oldest
    cache2 = LazyChunkCache(cache_dir, max_bytes=5, memory_max_bytes=5)
    assert cache2.disk_bytes <= 5


def test_lazy_chunk_cache_unlimited(tmp_path: Path):
    cache = LazyChunkCache(tmp_path / "cache", max_bytes=0)
    for i in range(5):
        cache.put(_hex(f"u{i}"), b"x" * 100)
    assert cache.disk_bytes == 500


def test_lazy_chunk_fetcher_singleflight_and_prefetch(tmp_path: Path):
    cache = LazyChunkCache(tmp_path / "cache", max_bytes=1024 * 1024)
    calls: List[List[str]] = []
    calls_lock = threading.Lock()
    gate = threading.Event()

    chunks_data = {
        _hex("w0"): b"chunk-0000",
        _hex("w1"): b"chunk-1111",
        _hex("w2"): b"chunk-2222",
    }

    def fetch_fn(wanted: Sequence[Tuple[str, str, Optional[int]]]) -> Dict[str, bytes]:
        wids = [w[1] for w in wanted]
        with calls_lock:
            calls.append(wids)
        if _hex("w0") in wids:
            gate.wait(timeout=2.0)
        return {wid: chunks_data[wid] for wid in wids}

    def unpack_fn(plain_id: str, wire_id: str, blob: bytes) -> bytes:
        return blob

    fetcher = LazyChunkFetcher(fetch_fn, unpack_fn, cache, max_workers=2)
    try:
        c0 = {"plain_id": _hex("p0"), "wire_id": _hex("w0"), "store": "s", "size": 10}
        results: List[bytes] = []
        errors: List[BaseException] = []

        def worker():
            try:
                results.append(fetcher.get_chunk(c0))
            except BaseException as exc:
                errors.append(exc)

        t1 = threading.Thread(target=worker)
        t2 = threading.Thread(target=worker)
        t1.start()
        t2.start()
        time.sleep(0.05)
        gate.set()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)

        assert not errors
        assert results == [b"chunk-0000", b"chunk-0000"]
        # Singleflight: only 1 fetch call for w0
        assert sum(1 for c in calls if _hex("w0") in c) == 1

        # Prefetch w1 and w2
        c1 = {"plain_id": _hex("p1"), "wire_id": _hex("w1"), "store": "s", "size": 10}
        c2 = {"plain_id": _hex("p2"), "wire_id": _hex("w2"), "store": "s", "size": 10}
        fetcher.prefetch([c1, c2])
        deadline = time.time() + 2.0
        while time.time() < deadline and not (cache.has(_hex("p1")) and cache.has(_hex("p2"))):
            time.sleep(0.01)
        assert cache.get(_hex("p1")) == b"chunk-1111"
        assert cache.get(_hex("p2")) == b"chunk-2222"
    finally:
        fetcher.close()


def test_lazy_tree_fuse_on_demand_and_sequential_prefetch(tmp_path: Path):
    cache = LazyChunkCache(tmp_path / "cache", max_bytes=1024 * 1024)
    fetched_wires: List[str] = []
    fetch_lock = threading.Lock()

    payloads = [b"AAAA", b"BBBB", b"CCCC", b"DDDD"]
    chunks = []
    wire_to_blob: Dict[str, bytes] = {}
    offset = 0
    for i, part in enumerate(payloads):
        wid = _hex(f"wire-{i}")
        pid = _hex(f"plain-{i}")
        wire_to_blob[wid] = part
        chunks.append(
            {
                "plain_id": pid,
                "wire_id": wid,
                "store": "ost1",
                "offset": offset,
                "size": len(part),
            }
        )
        offset += len(part)

    entries = [
        {"path": "sub", "type": "dir"},
        {"path": "sub/data.bin", "type": "file", "size": offset, "chunks": chunks},
        {"path": "other/ignore.txt", "type": "file", "size": 3, "chunks": []},
    ]

    def fetch_fn(wanted: Sequence[Tuple[str, str, Optional[int]]]) -> Dict[str, bytes]:
        with fetch_lock:
            for _, wid, _ in wanted:
                fetched_wires.append(wid)
        return {wid: wire_to_blob[wid] for _, wid, _ in wanted}

    fetcher = LazyChunkFetcher(fetch_fn, lambda p, w, b: b, cache, max_workers=2)
    fuse_ops = LazyTreeFuse(entries, fetcher, sub_path="sub", prefetch_chunks=2)
    try:
        # Metadata operations do not fetch any chunks
        assert fuse_ops.readdir("/") == [".", "..", "data.bin"]
        st = fuse_ops.getattr("/data.bin")
        assert stat.S_ISREG(st["st_mode"])
        assert st["st_size"] == 16
        assert fetched_wires == []

        with pytest.raises(OSError) as exc_info:
            fuse_ops.getattr("/.DS_Store")
        assert exc_info.value.errno == errno.ENOENT

        # Read-only enforcement
        with pytest.raises(OSError) as ro_exc:
            fuse_ops.open("/data.bin", os.O_WRONLY)
        assert ro_exc.value.errno == errno.EROFS
        with pytest.raises(OSError) as ro_exc2:
            fuse_ops.write("/data.bin", b"x", 0)
        assert ro_exc2.value.errno == errno.EROFS

        # Partial read across chunk 0 and chunk 1 only fetches those (plus prefetch)
        fh = fuse_ops.open("/data.bin", os.O_RDONLY)
        assert fuse_ops.read("/data.bin", 4, 2, fh) == b"AABB"
        assert fuse_ops.read("/data.bin", 4, 6, fh) == b"BBCC"
        fuse_ops.release("/data.bin", fh)

        # Wait briefly for background prefetch of chunk 3
        deadline = time.time() + 2.0
        while time.time() < deadline and not cache.has(chunks[3]["plain_id"]):
            time.sleep(0.01)
        assert cache.has(chunks[3]["plain_id"])
    finally:
        fuse_ops.destroy("/")


def test_simple_cli_mount_forwards_lazy_options(monkeypatch, tmp_path: Path):
    captured: Dict[str, List[str]] = {}

    def fake_cli_main(argv: List[str]) -> int:
        captured["argv"] = list(argv)
        return 0

    monkeypatch.setattr(cli_main, "main", fake_cli_main)
    rc = simple_cli.main(
        [
            "mount",
            "myremote:sub",
            str(tmp_path / "mnt"),
            "--lazy",
            "--cache-size",
            "512M",
            "--cache-dir",
            str(tmp_path / "cache"),
            "--prefetch",
            "12",
            "--allow-other",
            "--debug",
            "--backend",
            "fuse-t",
        ]
    )
    assert rc == 0
    assert captured["argv"] == [
        "mount",
        "myremote:sub",
        str(tmp_path / "mnt"),
        "--lazy",
        "--cache-size",
        "512M",
        "--cache-dir",
        str(tmp_path / "cache"),
        "--prefetch",
        "12",
        "--allow-other",
        "--debug",
        "--backend",
        "fuse-t",
    ]


def test_cli_main_mount_parser_accepts_lazy_options():
    parser = cli_main.build_parser()
    ns = parser.parse_args(
        [
            "mount",
            "local:",
            "/tmp/mnt",
            "--lazy",
            "--cache-size",
            "1.5G",
            "--cache-dir",
            "/tmp/lazy-cache",
            "--prefetch",
            "16",
        ]
    )
    assert ns.lazy is True
    assert ns.cache_size == "1.5G"
    assert ns.cache_dir == "/tmp/lazy-cache"
    assert ns.prefetch == 16


def test_lazy_tree_fuse_writable_overlay_and_copy_up(tmp_path: Path):
    cache = LazyChunkCache(tmp_path / "cache", max_bytes=1024 * 1024)
    fetched_wires: List[str] = []

    untouched_wid = _hex("untouched-w")
    edit_wid = _hex("edit-w")
    del_wid = _hex("del-w")
    blobs = {
        untouched_wid: b"UNTOUCHED-DATA",
        edit_wid: b"hello world",
        del_wid: b"to be deleted",
    }
    entries = [
        {
            "path": "untouched.bin",
            "type": "file",
            "size": len(blobs[untouched_wid]),
            "chunks": [{"plain_id": _hex("untouched-p"), "wire_id": untouched_wid, "store": "s", "offset": 0, "size": len(blobs[untouched_wid])}],
        },
        {
            "path": "edit.txt",
            "type": "file",
            "size": len(blobs[edit_wid]),
            "chunks": [{"plain_id": _hex("edit-p"), "wire_id": edit_wid, "store": "s", "offset": 0, "size": len(blobs[edit_wid])}],
        },
        {
            "path": "delete_me.txt",
            "type": "file",
            "size": len(blobs[del_wid]),
            "chunks": [{"plain_id": _hex("del-p"), "wire_id": del_wid, "store": "s", "offset": 0, "size": len(blobs[del_wid])}],
        },
    ]

    def fetch_fn(wanted):
        for _, wid, _ in wanted:
            fetched_wires.append(wid)
        return {wid: blobs[wid] for _, wid, _ in wanted}

    flushed: List[Tuple[Path, set]] = []
    fetcher = LazyChunkFetcher(fetch_fn, lambda p, w, b: b, cache)
    ov_dir = tmp_path / "overlay"
    fuse_ops = LazyTreeFuse(
        entries,
        fetcher,
        read_only=False,
        overlay_dir=ov_dir,
        flush_callback=lambda d, deleted: flushed.append((d, set(deleted))),
        sync_delay=0.0,
    )
    try:
        # Create new file without fetching anything
        fuse_ops.mkdir("/newdir", 0o755)
        fh_new = fuse_ops.create("/newdir/added.txt", 0o644, os.O_CREAT | os.O_RDWR)
        fuse_ops.write("/newdir/added.txt", b"added content", 0, fh_new)
        fuse_ops.release("/newdir/added.txt", fh_new)
        assert fetched_wires == []

        # Partial write on edit.txt -> copies up edit.txt only
        fh_ed = fuse_ops.open("/edit.txt", os.O_RDWR)
        fuse_ops.write("/edit.txt", b"WORLD", 6, fh_ed)
        assert fuse_ops.read("/edit.txt", 11, 0, fh_ed) == b"hello WORLD"
        fuse_ops.release("/edit.txt", fh_ed)
        assert untouched_wid not in fetched_wires
        assert edit_wid in fetched_wires

        # Delete delete_me.txt
        fuse_ops.unlink("/delete_me.txt")
        assert sorted(fuse_ops.readdir("/")) == [".", "..", "edit.txt", "newdir", "untouched.bin"]
        assert fuse_ops.readdir("/newdir") == [".", "..", "added.txt"]
    finally:
        fuse_ops.destroy("/")
    assert len(flushed) >= 1
    assert "/delete_me.txt" in flushed[-1][1]


def test_lazy_write_push_overlay_roundtrip(tmp_path: Path):
    import subprocess
    from dfs.l1_delegation import create_delegation_envelope
    from dfs.l2_registry import DirectoryRegistryService
    from dfs.l3_store import ChunkStoreServer
    from dfs.l5_fs import DFSNode

    def _kp(name: str):
        priv = tmp_path / name
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", f"{name}@t", "-f", str(priv)],
            check=True,
            capture_output=True,
        )
        return priv, Path(f"{priv}.pub").read_text(encoding="utf-8").strip()

    root_priv, root_pub = _kp("root")
    writer_priv, writer_pub = _kp("writer")
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key), "-out", str(cert), "-days", "1", "-nodes", "-subj", "/CN=localhost"],
        check=True,
        capture_output=True,
    )

    ost = ChunkStoreServer(cert, key)
    try:
        reg = DirectoryRegistryService("/lazy.local", root_pub)
        now = int(time.time())
        deleg = create_delegation_envelope(root_priv, "/lazy.local", "/lazy.local/ds", writer_pub, 1, 0, now, now + 3600)
        reg.register_delegation(deleg, now=now)

        writer = DFSNode(
            "writer", "/lazy.local/ds", tmp_path / "w_mount",
            writer_priv, writer_pub, "sec", reg, "127.0.0.1", ost.port, root_pubkey=root_pub,
        )
        (writer.clayfs.work_tree / "untouched.bin").write_bytes(b"BIG_UNTOUCHED" * 1000)
        (writer.clayfs.work_tree / "edit.txt").write_text("before", encoding="utf-8")
        (writer.clayfs.work_tree / "gone.txt").write_text("bye", encoding="utf-8")
        writer.push(delegation_epoch=1, now=now)

        # Lazy mount on a separate node
        lazy_node = DFSNode(
            "lazy", "/lazy.local/ds", tmp_path / "l_mount",
            writer_priv, writer_pub, "sec", reg, "127.0.0.1", ost.port, root_pubkey=root_pub,
        )
        entries = lazy_node.list_remote()
        untouched_wids = {c["wire_id"] for e in entries if e["path"] == "untouched.bin" for c in e["chunks"]}
        fetched_wids: List[str] = []

        def fetch_fn(wanted):
            for _, wid, _ in wanted:
                fetched_wids.append(wid)
            with lazy_node.read_ost.session():
                return lazy_node.read_builder._fetch_grouped(wanted)

        cache = LazyChunkCache(tmp_path / "l_cache", max_bytes=10 * 1024 * 1024)
        fetcher = LazyChunkFetcher(fetch_fn, lazy_node.read_builder.crypto.unpack_chunk, cache, default_store=lazy_node.read_builder.default_store)
        ov_dir = tmp_path / "l_overlay"

        def on_flush(ov: Path, deleted: set):
            lazy_node.push_overlay(entries, ov, sorted(deleted), delegation_epoch=1, now=now + 1)

        ops = LazyTreeFuse(
            entries, fetcher, read_only=False, overlay_dir=ov_dir, flush_callback=on_flush, sync_delay=0.0
        )
        fh = ops.open("/edit.txt", os.O_RDWR | os.O_TRUNC)
        ops.write("/edit.txt", b"after", 0, fh)
        ops.release("/edit.txt", fh)
        fh2 = ops.create("/added.txt", 0o644, os.O_CREAT | os.O_RDWR)
        ops.write("/added.txt", b"new-file", 0, fh2)
        ops.release("/added.txt", fh2)
        ops.unlink("/gone.txt")
        ops.destroy("/")

        # untouched.bin chunks were NEVER downloaded!
        assert not (set(fetched_wids) & untouched_wids)

        # Fresh verifier node pulls the committed v2
        verifier = DFSNode(
            "verify", "/lazy.local/ds", tmp_path / "v_mount",
            writer_priv, writer_pub, "sec", reg, "127.0.0.1", ost.port, root_pubkey=root_pub,
        )
        verifier.pull()
        assert (verifier.clayfs.work_tree / "untouched.bin").read_bytes() == b"BIG_UNTOUCHED" * 1000
        assert (verifier.clayfs.work_tree / "edit.txt").read_bytes() == b"after"
        assert (verifier.clayfs.work_tree / "added.txt").read_bytes() == b"new-file"
        assert not (verifier.clayfs.work_tree / "gone.txt").exists()
    finally:
        ost.close()

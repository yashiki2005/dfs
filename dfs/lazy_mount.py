#!/usr/bin/env python3
"""オンデマンド遅延フェッチ + LRU キャッシュ + 先読み対応の FUSE マウント。

``dfs mount --lazy`` / ``dfscli mount --lazy`` で使用し、
リモートツリーを全量 ``pull`` せずにメタデータだけでマウントして、
``read()`` されたチャンクだけをオンデマンドで取得・復号・キャッシュする。
"""

from __future__ import annotations

import bisect
import concurrent.futures
import errno
import os
import re
import shutil
import stat
import tempfile
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .path_safety import UnsafePathError, _relative_parts, safe_target

DEFAULT_LAZY_CACHE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
DEFAULT_PREFETCH_CHUNKS = 8
DEFAULT_MEMORY_CACHE_BYTES = 64 * 1024 * 1024  # 64 MiB

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SIZE_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([a-zA-Z]*)\s*$")
_SIZE_UNITS: Dict[str, int] = {
    "": 1,
    "b": 1,
    "k": 1024,
    "kb": 1000,
    "kib": 1024,
    "m": 1024**2,
    "mb": 1000**2,
    "mib": 1024**2,
    "g": 1024**3,
    "gb": 1000**3,
    "gib": 1024**3,
    "t": 1024**4,
    "tb": 1000**4,
    "tib": 1024**4,
}


def parse_byte_size(value: str | int) -> int:
    """``512M``, ``2G``, ``2GiB``, ``1073741824``, ``0`` などをバイト数へ変換する。"""
    if isinstance(value, bool):
        raise ValueError(f"不正なサイズ指定です: {value!r}")
    if isinstance(value, int):
        if value < 0:
            raise ValueError(f"サイズは 0 以上で指定してください: {value}")
        return value
    m = _SIZE_RE.match(str(value))
    if not m:
        raise ValueError(f"不正なサイズ指定です: {value!r}（例: 512M, 2G, 0）")
    num = float(m.group(1))
    unit = m.group(2).lower()
    if unit not in _SIZE_UNITS:
        raise ValueError(f"未対応のサイズ単位です: {m.group(2)!r}")
    result = int(num * _SIZE_UNITS[unit])
    if result < 0:
        raise ValueError(f"サイズは 0 以上で指定してください: {value!r}")
    return result


def _is_hex64(value: str) -> bool:
    return bool(value and _HEX64_RE.match(value))


class LazyChunkCache:
    """展開済み平文チャンクの 2 段 LRU キャッシュ（メモリ + ディスク）。

    ``max_bytes == 0`` のときはディスクキャッシュ容量を無制限として扱う。
    """

    def __init__(
        self,
        cache_dir: Path | str,
        *,
        max_bytes: int = DEFAULT_LAZY_CACHE_BYTES,
        memory_max_bytes: Optional[int] = None,
    ) -> None:
        if max_bytes < 0:
            raise ValueError("max_bytes must be >= 0")
        self.cache_dir = Path(cache_dir).resolve()
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.max_bytes = int(max_bytes)
        if memory_max_bytes is None:
            if self.max_bytes == 0:
                self.memory_max_bytes = DEFAULT_MEMORY_CACHE_BYTES
            else:
                self.memory_max_bytes = min(DEFAULT_MEMORY_CACHE_BYTES, max(1024 * 1024, self.max_bytes // 8))
        else:
            self.memory_max_bytes = max(0, int(memory_max_bytes))

        self._lock = threading.Lock()
        self._mem: "OrderedDict[str, bytes]" = OrderedDict()
        self._mem_bytes = 0
        self._disk: "OrderedDict[str, int]" = OrderedDict()
        self._disk_bytes = 0
        self._scan_existing()

    def _chunk_path(self, cache_key: str) -> Path:
        if not _is_hex64(cache_key):
            raise ValueError(f"Invalid chunk cache key: {cache_key!r}")
        return self.cache_dir / f"{cache_key.lower()}.chunk"

    def _scan_existing(self) -> None:
        items: List[Tuple[float, str, int]] = []
        for entry in self.cache_dir.iterdir():
            if not entry.is_file() or entry.suffix != ".chunk":
                continue
            stem = entry.stem
            if not _is_hex64(stem):
                continue
            try:
                st = entry.stat()
            except OSError:
                continue
            items.append((st.st_mtime, stem.lower(), st.st_size))
        items.sort(key=lambda item: item[0])
        for _, key, size in items:
            self._disk[key] = size
            self._disk_bytes += size
        self._evict_disk_locked(reserve=0)

    def _evict_disk_locked(self, reserve: int) -> None:
        if self.max_bytes <= 0:
            return
        while self._disk and (self._disk_bytes + reserve > self.max_bytes):
            old_key, old_size = self._disk.popitem(last=False)
            self._disk_bytes = max(0, self._disk_bytes - old_size)
            try:
                self._chunk_path(old_key).unlink(missing_ok=True)
            except OSError:
                pass

    def _put_mem_locked(self, key: str, data: bytes) -> None:
        if self.memory_max_bytes <= 0 or len(data) > self.memory_max_bytes:
            return
        prev = self._mem.pop(key, None)
        if prev is not None:
            self._mem_bytes -= len(prev)
        while self._mem and (self._mem_bytes + len(data) > self.memory_max_bytes):
            _, evicted = self._mem.popitem(last=False)
            self._mem_bytes -= len(evicted)
        self._mem[key] = data
        self._mem_bytes += len(data)

    def get(self, cache_key: str) -> Optional[bytes]:
        if not _is_hex64(cache_key):
            return None
        key = cache_key.lower()
        with self._lock:
            data = self._mem.get(key)
            if data is not None:
                self._mem.move_to_end(key)
                return data
            size = self._disk.get(key)
            if size is None:
                return None
            path = self._chunk_path(key)
        try:
            data = path.read_bytes()
        except FileNotFoundError:
            with self._lock:
                old_size = self._disk.pop(key, None)
                if old_size is not None:
                    self._disk_bytes = max(0, self._disk_bytes - old_size)
            return None
        with self._lock:
            if key in self._disk:
                self._disk.move_to_end(key)
            self._put_mem_locked(key, data)
        return data

    def has(self, cache_key: str) -> bool:
        if not _is_hex64(cache_key):
            return False
        key = cache_key.lower()
        with self._lock:
            return key in self._mem or key in self._disk

    def put(self, cache_key: str, data: bytes) -> None:
        if not _is_hex64(cache_key):
            return
        key = cache_key.lower()
        size = len(data)
        with self._lock:
            self._put_mem_locked(key, data)
            if self.max_bytes > 0 and size > self.max_bytes:
                return
            if key in self._disk:
                self._disk.move_to_end(key)
                return
            self._evict_disk_locked(reserve=size)

        path = self._chunk_path(key)
        fd, tmp_name = tempfile.mkstemp(prefix=".lazy_", suffix=".tmp", dir=str(self.cache_dir))
        tmp = Path(tmp_name)
        try:
            try:
                f = os.fdopen(fd, "wb")
            except Exception:
                os.close(fd)
                raise
            with f:
                f.write(data)
            os.replace(tmp, path)
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass

        with self._lock:
            if key not in self._disk:
                self._evict_disk_locked(reserve=size)
                self._disk[key] = size
                self._disk_bytes += size
            else:
                self._disk.move_to_end(key)

    @property
    def disk_bytes(self) -> int:
        with self._lock:
            return self._disk_bytes

    @property
    def mem_bytes(self) -> int:
        with self._lock:
            return self._mem_bytes


class LazyChunkFetcher:
    """Singleflight + 非同期先読み付きのオンデマンドチャンク取得器。"""

    def __init__(
        self,
        fetch_fn: Callable[[Sequence[Tuple[str, str, Optional[int]]]], Dict[str, bytes]],
        unpack_fn: Callable[[str, str, bytes], bytes],
        cache: LazyChunkCache,
        *,
        default_store: str = "",
        max_workers: int = 4,
    ) -> None:
        self._fetch_fn = fetch_fn
        self._unpack_fn = unpack_fn
        self.cache = cache
        self.default_store = default_store
        self._fetch_lock = threading.Lock()
        self._flight_lock = threading.Lock()
        self._inflight: Dict[str, threading.Event] = {}
        self._results: Dict[str, bytes] = {}
        self._errors: Dict[str, BaseException] = {}
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, int(max_workers)),
            thread_name_prefix="dfs-lazy-fetch",
        )
        self._closed = False

    def _cache_key(self, chunk: Dict[str, Any]) -> str:
        return str(chunk.get("plain_id") or chunk.get("wire_id") or "").lower()

    def _fetch_and_store(self, chunks: Sequence[Dict[str, Any]]) -> None:
        wanted: List[Tuple[str, str, Optional[int]]] = []
        by_wire: Dict[str, List[Dict[str, Any]]] = {}
        for chunk in chunks:
            wid = str(chunk["wire_id"])
            if wid not in by_wire:
                wanted.append((
                    str(chunk.get("store") or self.default_store),
                    wid,
                    chunk.get("size"),
                ))
            by_wire.setdefault(wid, []).append(chunk)

        try:
            with self._fetch_lock:
                blobs = self._fetch_fn(wanted)
            for wid, chunk_list in by_wire.items():
                blob = blobs.get(wid)
                if blob is None:
                    raise FileNotFoundError(f"Missing remote chunk: {wid}")
                c0 = chunk_list[0]
                plain = self._unpack_fn(str(c0["plain_id"]), wid, blob)
                self.cache.put(self._cache_key(c0), plain)
                with self._flight_lock:
                    self._results[wid] = plain
        except BaseException as exc:
            with self._flight_lock:
                for wid in by_wire:
                    self._errors[wid] = exc
        finally:
            with self._flight_lock:
                for wid in by_wire:
                    ev = self._inflight.pop(wid, None)
                    if ev is not None:
                        ev.set()

    def get_chunk(self, chunk: Dict[str, Any]) -> bytes:
        """1 チャンクを取得・復号して返す（キャッシュヒット時は即返却）。"""
        key = self._cache_key(chunk)
        cached = self.cache.get(key)
        if cached is not None:
            return cached

        wid = str(chunk["wire_id"])
        leader = False
        with self._flight_lock:
            cached = self.cache.get(key)
            if cached is not None:
                return cached
            ev = self._inflight.get(wid)
            if ev is None:
                ev = threading.Event()
                self._inflight[wid] = ev
                self._results.pop(wid, None)
                self._errors.pop(wid, None)
                leader = True

        if leader:
            self._fetch_and_store([chunk])

        ev.wait()
        with self._flight_lock:
            err = self._errors.get(wid)
            data = self._results.get(wid)
        if err is not None:
            raise err
        if data is not None:
            return data
        cached = self.cache.get(key)
        if cached is not None:
            return cached
        raise FileNotFoundError(f"Chunk fetch produced no data: {wid}")

    def prefetch(self, chunks: Sequence[Dict[str, Any]]) -> None:
        """未キャッシュかつ未取得中のチャンクをバックグラウンドで先読みする。"""
        if self._closed or not chunks:
            return
        to_fetch: List[Dict[str, Any]] = []
        with self._flight_lock:
            for chunk in chunks:
                key = self._cache_key(chunk)
                wid = str(chunk["wire_id"])
                if self.cache.has(key) or wid in self._inflight:
                    continue
                self._inflight[wid] = threading.Event()
                self._results.pop(wid, None)
                self._errors.pop(wid, None)
                to_fetch.append(chunk)
        if not to_fetch:
            return
        try:
            self._executor.submit(self._fetch_and_store, to_fetch)
        except RuntimeError:
            with self._flight_lock:
                for chunk in to_fetch:
                    wid = str(chunk["wire_id"])
                    ev = self._inflight.pop(wid, None)
                    if ev is not None:
                        ev.set()

    def close(self) -> None:
        self._closed = True
        self._executor.shutdown(wait=False, cancel_futures=True)


class LazyTreeFuse:
    """オンデマンド遅延フェッチ + 書き込みオーバーレイ（Copy-up）対応の FUSE Operations。

    ``read_only=False`` かつ ``overlay_dir`` を指定すると、変更・新規作成されたファイルだけを
    ローカルのオーバーレイへ書き込み（既存ファイルの途中書き換え時のみそのファイルを Copy-up）、
    ``flush`` / ``fsync`` / ``release`` / ``destroy`` 時に ``flush_callback(overlay_dir, deleted_paths)`` を呼ぶ。
    """

    use_ns = False

    def __call__(self, op: str, *args: Any) -> Any:
        method = getattr(self, op, None)
        if method is None:
            raise OSError(errno.ENOTSUP, f"unsupported FUSE operation: {op}")
        return method(*args)

    def __init__(
        self,
        entries: Sequence[Dict[str, Any]],
        fetcher: LazyChunkFetcher,
        *,
        sub_path: str = "",
        prefetch_chunks: int = DEFAULT_PREFETCH_CHUNKS,
        read_only: bool = True,
        overlay_dir: Optional[Path | str] = None,
        flush_callback: Optional[Callable[[Path, set], None]] = None,
        sync_delay: float = 0.5,
    ) -> None:
        self.fetcher = fetcher
        self.prefetch_chunks = max(0, int(prefetch_chunks))
        self.read_only = bool(read_only)
        self.overlay_dir: Optional[Path] = (
            Path(overlay_dir).resolve() if overlay_dir is not None else None
        )
        if self.overlay_dir is not None and not self.read_only:
            self.overlay_dir.mkdir(parents=True, exist_ok=True)
        self.flush_callback = flush_callback
        self.sync_delay = max(0.0, float(sync_delay))

        self._now = time.time()
        self._uid = os.getuid() if hasattr(os, "getuid") else 0
        self._gid = os.getgid() if hasattr(os, "getgid") else 0
        self._lock = threading.RLock()
        self._flush_lock = threading.Lock()
        self._dirty = False
        self._timer: Optional[threading.Timer] = None
        self._next_fh = 1
        # fh -> {"mode": "remote", "last_end": int, "streak": int} | {"mode": "overlay", "fd": int}
        self._fh_state: Dict[int, Dict[str, Any]] = {}
        self._deleted: set[str] = set()

        self._dirs: Dict[str, List[str]] = {"/": []}
        self._files: Dict[str, Dict[str, Any]] = {}
        self._inos: Dict[str, int] = {"/": 1}
        self._build_index(entries, sub_path=sub_path)

    def _normalize_rel(self, raw_path: str, sub_path: str) -> Optional[str]:
        try:
            clean = "/".join(_relative_parts(raw_path.strip("/")))
        except UnsafePathError:
            return None
        if not clean:
            return None
        if sub_path:
            try:
                sub_clean = "/".join(_relative_parts(sub_path.strip("/")))
            except UnsafePathError:
                return None
            if clean == sub_clean:
                return ""
            prefix = f"{sub_clean}/"
            if not clean.startswith(prefix):
                return None
            return clean[len(prefix) :]
        return clean

    def _ensure_parent_dirs(self, rel_path: str) -> None:
        parts = [p for p in rel_path.split("/") if p]
        cur = "/"
        for part in parts[:-1]:
            nxt = f"/{part}" if cur == "/" else f"{cur}/{part}"
            if nxt not in self._dirs:
                self._dirs[nxt] = []
                self._inos[nxt] = len(self._inos) + 1
                self._dirs[cur].append(part)
            cur = nxt

    def _build_index(self, entries: Sequence[Dict[str, Any]], *, sub_path: str) -> None:
        for entry in entries:
            rel = self._normalize_rel(str(entry.get("path", "")), sub_path)
            if not rel:
                continue
            fuse_path = f"/{rel}"
            self._ensure_parent_dirs(rel)
            parent, _, name = fuse_path.rpartition("/")
            parent = parent or "/"
            etype = entry.get("type")
            if etype == "dir":
                if fuse_path not in self._dirs:
                    self._dirs[fuse_path] = []
                    self._inos[fuse_path] = len(self._inos) + 1
                if name not in self._dirs[parent]:
                    self._dirs[parent].append(name)
            elif etype == "file":
                chunks = list(entry.get("chunks") or [])
                offsets = [int(c.get("offset", 0)) for c in chunks]
                size = int(entry.get("size", 0))
                self._files[fuse_path] = {
                    "size": size,
                    "chunks": chunks,
                    "offsets": offsets,
                }
                self._inos[fuse_path] = len(self._inos) + 1
                if name not in self._dirs[parent]:
                    self._dirs[parent].append(name)
        for children in self._dirs.values():
            children.sort()

    def _norm_fuse_path(self, path: str) -> str:
        if not path or path == "/":
            return "/"
        clean = "/" + "/".join(p for p in path.split("/") if p and p != ".")
        return clean

    def _overlay_path(self, fuse_path: str) -> Optional[Path]:
        if self.overlay_dir is None:
            return None
        if fuse_path == "/":
            return self.overlay_dir
        rel = fuse_path.lstrip("/")
        try:
            return safe_target(self.overlay_dir, rel)
        except UnsafePathError as e:
            raise OSError(errno.EACCES, str(e)) from e

    def _is_deleted_locked(self, fuse_path: str) -> bool:
        if fuse_path in self._deleted:
            return True
        if fuse_path == "/":
            return False
        parts = [p for p in fuse_path.strip("/").split("/") if p]
        for i in range(1, len(parts)):
            anc = "/" + "/".join(parts[:i])
            if anc in self._deleted:
                return True
        return False

    def _unmark_deleted_locked(self, fuse_path: str) -> None:
        self._deleted.discard(fuse_path)

    def _require_writable(self) -> Path:
        if self.read_only or self.overlay_dir is None:
            raise OSError(errno.EROFS, os.strerror(errno.EROFS))
        return self.overlay_dir

    def _mark_dirty(self) -> None:
        if self.read_only:
            raise OSError(errno.EROFS, os.strerror(errno.EROFS))
        with self._lock:
            self._dirty = True

    def _take_dirty_locked(self) -> bool:
        if not self._dirty or self.read_only or self.flush_callback is None:
            return False
        self._dirty = False
        return True

    def _run_flush_callback(self) -> None:
        if self.flush_callback is None or self.overlay_dir is None:
            return
        with self._flush_lock:
            with self._lock:
                deleted_snap = set(self._deleted)
            try:
                self.flush_callback(self.overlay_dir, deleted_snap)
            except Exception:
                with self._lock:
                    self._dirty = True
                raise

    def _timer_flush(self) -> None:
        with self._lock:
            self._timer = None
            should_flush = self._take_dirty_locked()
        if not should_flush:
            return
        try:
            self._run_flush_callback()
        except Exception as e:  # noqa: BLE001
            import sys

            print(f"[dfscli] lazy mount flush failed: {e}", file=sys.stderr)

    def _schedule_flush(self) -> bool:
        with self._lock:
            if self.read_only or self.flush_callback is None:
                return False
            if self.sync_delay <= 0:
                return self._take_dirty_locked()
            if self._timer is not None:
                self._timer.cancel()
            self._timer = threading.Timer(self.sync_delay, self._timer_flush)
            self._timer.daemon = True
            self._timer.start()
            return False

    def _copy_up(self, fuse_path: str, *, truncate: bool = False) -> Path:
        ov_root = self._require_writable()
        ov = self._overlay_path(fuse_path)
        assert ov is not None
        if ov.exists() and not truncate:
            return ov
        ov.parent.mkdir(parents=True, exist_ok=True)
        if truncate or fuse_path not in self._files:
            with open(ov, "wb"):
                pass
            return ov

        fentry = self._files[fuse_path]
        fd, tmp_name = tempfile.mkstemp(prefix=".copyup_", suffix=".tmp", dir=str(ov.parent))
        tmp = Path(tmp_name)
        try:
            try:
                f = os.fdopen(fd, "wb")
            except Exception:
                os.close(fd)
                raise
            with f:
                for chunk in fentry["chunks"]:
                    f.write(self.fetcher.get_chunk(chunk))
            os.replace(tmp, ov)
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
        return ov

    def _stat_dict(self, st: os.stat_result) -> Dict[str, Any]:
        return {
            "st_mode": st.st_mode,
            "st_ino": st.st_ino,
            "st_dev": st.st_dev,
            "st_nlink": st.st_nlink,
            "st_uid": st.st_uid,
            "st_gid": st.st_gid,
            "st_size": st.st_size,
            "st_atime": st.st_atime,
            "st_mtime": st.st_mtime,
            "st_ctime": st.st_ctime,
            "st_blocks": getattr(st, "st_blocks", 0),
            "st_blksize": getattr(st, "st_blksize", 4096),
        }

    def getattr(self, path: str, fh: int | None = None) -> Dict[str, Any]:
        p = self._norm_fuse_path(path)
        with self._lock:
            if self._is_deleted_locked(p):
                raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        ov = self._overlay_path(p)
        if ov is not None:
            try:
                st = os.lstat(ov)
                if not stat.S_ISLNK(st.st_mode):
                    return self._stat_dict(st)
            except FileNotFoundError:
                pass

        if p in self._dirs:
            mode = stat.S_IFDIR | (0o555 if self.read_only else 0o755)
            return {
                "st_mode": mode,
                "st_ino": self._inos[p],
                "st_dev": 0,
                "st_nlink": 2,
                "st_uid": self._uid,
                "st_gid": self._gid,
                "st_size": 0,
                "st_atime": self._now,
                "st_mtime": self._now,
                "st_ctime": self._now,
                "st_blocks": 0,
                "st_blksize": 65536,
            }
        fentry = self._files.get(p)
        if fentry is not None:
            size = fentry["size"]
            mode = stat.S_IFREG | (0o444 if self.read_only else 0o644)
            return {
                "st_mode": mode,
                "st_ino": self._inos[p],
                "st_dev": 0,
                "st_nlink": 1,
                "st_uid": self._uid,
                "st_gid": self._gid,
                "st_size": size,
                "st_atime": self._now,
                "st_mtime": self._now,
                "st_ctime": self._now,
                "st_blocks": (size + 511) // 512,
                "st_blksize": 65536,
            }
        raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))

    def statfs(self, path: str) -> Dict[str, int]:
        usage = shutil.disk_usage(self.fetcher.cache.cache_dir)
        bsize = 4096
        return {
            "f_bsize": bsize,
            "f_frsize": bsize,
            "f_blocks": usage.total // bsize,
            "f_bfree": usage.free // bsize,
            "f_bavail": usage.free // bsize,
            "f_files": len(self._inos),
            "f_ffree": 0,
            "f_favail": 0,
            "f_flag": 0,
            "f_namemax": 255,
        }

    def readdir(self, path: str, fh: int | None = None) -> List[str]:
        p = self._norm_fuse_path(path)
        with self._lock:
            if self._is_deleted_locked(p):
                raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
            ov = self._overlay_path(p)
            ov_is_dir = ov is not None and ov.is_dir()
            ov_is_file = ov is not None and ov.is_file()
            if ov_is_file:
                raise OSError(errno.ENOTDIR, os.strerror(errno.ENOTDIR))

            base_children = self._dirs.get(p)
            if base_children is None and not ov_is_dir:
                if p in self._files:
                    raise OSError(errno.ENOTDIR, os.strerror(errno.ENOTDIR))
                raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))

            names: set[str] = set()
            if base_children is not None:
                for name in base_children:
                    child_p = f"/{name}" if p == "/" else f"{p}/{name}"
                    if not self._is_deleted_locked(child_p):
                        names.add(name)
            if ov_is_dir and ov is not None:
                for item in ov.iterdir():
                    if not item.is_symlink():
                        names.add(item.name)
            return [".", "..", *sorted(names)]

    def open(self, path: str, flags: int) -> int:
        p = self._norm_fuse_path(path)
        with self._lock:
            if self._is_deleted_locked(p):
                raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        ov = self._overlay_path(p)
        ov_exists = ov is not None and ov.exists()
        if ov is not None and ov.is_dir():
            raise OSError(errno.EISDIR, os.strerror(errno.EISDIR))
        if not ov_exists:
            if p in self._dirs:
                raise OSError(errno.EISDIR, os.strerror(errno.EISDIR))
            if p not in self._files:
                raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))

        write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        is_write = bool(flags & write_flags)
        if self.read_only and is_write:
            raise OSError(errno.EROFS, os.strerror(errno.EROFS))

        if is_write or ov_exists:
            ov_file = self._copy_up(p, truncate=bool(flags & os.O_TRUNC))
            no_follow = getattr(os, "O_NOFOLLOW", 0)
            acc_mode = flags & getattr(os, "O_ACCMODE", 0o3)
            open_flags = acc_mode | (flags & (os.O_APPEND | os.O_TRUNC)) | no_follow
            fd = os.open(ov_file, open_flags)
            if flags & os.O_TRUNC:
                self._mark_dirty()
            with self._lock:
                fh = self._next_fh
                self._next_fh += 1
                self._fh_state[fh] = {"mode": "overlay", "fd": fd}
                return fh

        with self._lock:
            fh = self._next_fh
            self._next_fh += 1
            self._fh_state[fh] = {"mode": "remote", "last_end": -1, "streak": 0}
            return fh

    def create(self, path: str, mode: int, flags: int = 0) -> int:
        self._require_writable()
        p = self._norm_fuse_path(path)
        ov = self._overlay_path(p)
        assert ov is not None
        ov.parent.mkdir(parents=True, exist_ok=True)
        no_follow = getattr(os, "O_NOFOLLOW", 0)
        open_flags = os.O_CREAT | os.O_RDWR | no_follow
        if flags & os.O_EXCL:
            open_flags |= os.O_EXCL
        else:
            open_flags |= os.O_TRUNC
        fd = os.open(ov, open_flags, mode & 0o777)
        with self._lock:
            self._unmark_deleted_locked(p)
            self._dirty = True
            fh = self._next_fh
            self._next_fh += 1
            self._fh_state[fh] = {"mode": "overlay", "fd": fd}
            return fh

    def flush(self, path: str, fh: int | None = None) -> None:
        if self._schedule_flush():
            self._run_flush_callback()

    def fsync(self, path: str, datasync: int, fh: int | None = None) -> None:
        if self._schedule_flush():
            self._run_flush_callback()

    def release(self, path: str, fh: int | None = None) -> None:
        if fh is not None:
            with self._lock:
                st = self._fh_state.pop(fh, None)
            if st and st.get("mode") == "overlay":
                try:
                    os.close(st["fd"])
                except OSError:
                    pass
        if self._schedule_flush():
            self._run_flush_callback()

    def read(
        self,
        path: str,
        size: int,
        offset: int,
        fh: int | None = None,
    ) -> bytes:
        p = self._norm_fuse_path(path)
        if fh is not None:
            with self._lock:
                st = self._fh_state.get(fh)
            if st and st.get("mode") == "overlay":
                fd = st["fd"]
                if hasattr(os, "pread"):
                    return os.pread(fd, size, offset)
                os.lseek(fd, offset, os.SEEK_SET)
                return os.read(fd, size)

        with self._lock:
            if self._is_deleted_locked(p):
                raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        ov = self._overlay_path(p)
        if ov is not None and ov.is_file():
            with open(ov, "rb") as f:
                f.seek(offset)
                return f.read(size)

        fentry = self._files.get(p)
        if fentry is None:
            if p in self._dirs:
                raise OSError(errno.EISDIR, os.strerror(errno.EISDIR))
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))

        file_size = fentry["size"]
        if size <= 0 or offset >= file_size or offset < 0:
            return b""

        end = min(file_size, offset + size)
        chunks = fentry["chunks"]
        offsets = fentry["offsets"]
        if not chunks:
            return b""

        idx = max(0, bisect.bisect_right(offsets, offset) - 1)
        out: List[bytes] = []
        last_idx = idx
        while idx < len(chunks):
            chunk = chunks[idx]
            c_off = offsets[idx]
            if c_off >= end:
                break
            chunk_bytes = self.fetcher.get_chunk(chunk)
            c_end = c_off + len(chunk_bytes)
            if c_end > offset:
                local_start = max(0, offset - c_off)
                local_end = min(len(chunk_bytes), end - c_off)
                if local_end > local_start:
                    out.append(chunk_bytes[local_start:local_end])
            last_idx = idx
            idx += 1

        if self.prefetch_chunks > 0 and last_idx + 1 < len(chunks):
            self._maybe_prefetch(fh, offset, end, chunks, last_idx)

        return b"".join(out)

    def write(
        self,
        path: str,
        data: bytes,
        offset: int,
        fh: int | None = None,
    ) -> int:
        self._require_writable()
        p = self._norm_fuse_path(path)
        self._mark_dirty()
        if fh is not None:
            with self._lock:
                st = self._fh_state.get(fh)
            if st and st.get("mode") == "overlay":
                fd = st["fd"]
                if hasattr(os, "pwrite"):
                    return os.pwrite(fd, data, offset)
                os.lseek(fd, offset, os.SEEK_SET)
                return os.write(fd, data)
        ov = self._copy_up(p)
        no_follow = getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(ov, os.O_RDWR | no_follow)
        try:
            if hasattr(os, "pwrite"):
                return os.pwrite(fd, data, offset)
            os.lseek(fd, offset, os.SEEK_SET)
            return os.write(fd, data)
        finally:
            os.close(fd)

    def truncate(self, path: str, length: int, fh: int | None = None) -> None:
        self._require_writable()
        p = self._norm_fuse_path(path)
        self._mark_dirty()
        if fh is not None:
            with self._lock:
                st = self._fh_state.get(fh)
            if st and st.get("mode") == "overlay":
                os.ftruncate(st["fd"], length)
                return
        ov = self._copy_up(p, truncate=(length == 0))
        os.truncate(ov, length)

    def mkdir(self, path: str, mode: int) -> None:
        self._require_writable()
        p = self._norm_fuse_path(path)
        ov = self._overlay_path(p)
        assert ov is not None
        ov.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self._unmark_deleted_locked(p)
            self._dirty = True

    def unlink(self, path: str) -> None:
        self._require_writable()
        p = self._norm_fuse_path(path)
        ov = self._overlay_path(p)
        existed = False
        if ov is not None and ov.is_file():
            ov.unlink()
            existed = True
        with self._lock:
            if p in self._files and not self._is_deleted_locked(p):
                self._deleted.add(p)
                existed = True
            if not existed:
                raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
            self._dirty = True

    def rmdir(self, path: str) -> None:
        self._require_writable()
        p = self._norm_fuse_path(path)
        children = self.readdir(p)
        if len(children) > 2:
            raise OSError(errno.ENOTEMPTY, os.strerror(errno.ENOTEMPTY))
        ov = self._overlay_path(p)
        if ov is not None and ov.is_dir():
            ov.rmdir()
        with self._lock:
            if p in self._dirs:
                self._deleted.add(p)
            self._dirty = True

    def rename(self, old: str, new: str) -> None:
        self._require_writable()
        p_old = self._norm_fuse_path(old)
        p_new = self._norm_fuse_path(new)
        if p_old == p_new:
            return
        with self._lock:
            if self._is_deleted_locked(p_old):
                raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        ov_old = self._overlay_path(p_old)
        ov_new = self._overlay_path(p_new)
        assert ov_old is not None and ov_new is not None
        is_dir = ov_old.is_dir() or (not ov_old.exists() and p_old in self._dirs)
        if is_dir:
            # Copy-up any remote files under p_old to p_new
            prefix = f"{p_old}/"
            for rfile in list(self._files.keys()):
                if rfile.startswith(prefix):
                    with self._lock:
                        if self._is_deleted_locked(rfile):
                            continue
                    rel_tail = rfile[len(prefix) :]
                    dst_p = f"{p_new}/{rel_tail}"
                    ov_src = self._copy_up(rfile)
                    ov_dst = self._overlay_path(dst_p)
                    assert ov_dst is not None
                    ov_dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(ov_src, ov_dst)
            if ov_old.is_dir():
                ov_new.parent.mkdir(parents=True, exist_ok=True)
                if ov_new.exists():
                    shutil.copytree(ov_old, ov_new, dirs_exist_ok=True)
                    shutil.rmtree(ov_old)
                else:
                    os.replace(ov_old, ov_new)
            with self._lock:
                if p_old in self._dirs:
                    self._deleted.add(p_old)
                self._unmark_deleted_locked(p_new)
                self._dirty = True
            return

        if not ov_old.exists():
            if p_old not in self._files:
                raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
            ov_old = self._copy_up(p_old)
        ov_new.parent.mkdir(parents=True, exist_ok=True)
        os.replace(ov_old, ov_new)
        with self._lock:
            if p_old in self._files:
                self._deleted.add(p_old)
            self._unmark_deleted_locked(p_new)
            self._dirty = True

    def chmod(self, path: str, mode: int) -> None:
        self._require_writable()
        p = self._norm_fuse_path(path)
        ov = self._overlay_path(p)
        if ov is not None and ov.exists():
            os.chmod(ov, mode)
        elif p in self._files:
            ov = self._copy_up(p)
            os.chmod(ov, mode)
        self._mark_dirty()

    def utimens(self, path: str, times: Optional[Tuple[float, float]] = None) -> None:
        self._require_writable()
        p = self._norm_fuse_path(path)
        ov = self._overlay_path(p)
        if ov is not None and ov.exists():
            os.utime(ov, times)
        elif p in self._files:
            ov = self._copy_up(p)
            os.utime(ov, times)
        self._mark_dirty()

    def _maybe_prefetch(
        self,
        fh: int | None,
        offset: int,
        end: int,
        chunks: List[Dict[str, Any]],
        last_idx: int,
    ) -> None:
        seq_streak = 1
        if fh is not None:
            with self._lock:
                st = self._fh_state.get(fh)
                if st and st.get("mode") == "remote":
                    prev_end = int(st.get("last_end", -1))
                    prev_streak = int(st.get("streak", 0))
                    if prev_end >= 0 and offset == prev_end:
                        seq_streak = prev_streak + 1
                    elif offset == 0:
                        seq_streak = 1
                    else:
                        seq_streak = 0
                    st["last_end"] = end
                    st["streak"] = seq_streak
        if seq_streak <= 0:
            return
        n_prefetch = min(self.prefetch_chunks, 2 ** min(seq_streak, 4))
        self.fetcher.prefetch(chunks[last_idx + 1 : last_idx + 1 + n_prefetch])

    def destroy(self, path: str) -> None:
        with self._lock:
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            open_fds = [
                st["fd"]
                for st in self._fh_state.values()
                if st.get("mode") == "overlay" and "fd" in st
            ]
            self._fh_state.clear()
            should_flush = self._take_dirty_locked()
        for fd in open_fds:
            try:
                os.close(fd)
            except OSError:
                pass
        if should_flush:
            self._run_flush_callback()
        self.fetcher.close()

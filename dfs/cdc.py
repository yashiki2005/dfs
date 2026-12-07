#!/usr/bin/env python3
"""Content-Defined Chunking (FastCDC) 実装。

固定長チャンクに加えて可変長チャンク分割（FastCDC）を提供し、
巨大ファイルの先頭・途中への挿入や編集時に後続チャンクの境界がずれるのを防ぐ。
"""

from __future__ import annotations

import hashlib
from typing import BinaryIO, Iterator

DEFAULT_CDC_MIN_BYTES = 256 * 1024       # 256 KiB
DEFAULT_CDC_AVG_BYTES = 1024 * 1024      # 1 MiB
DEFAULT_CDC_MAX_BYTES = 4 * 1024 * 1024  # 4 MiB

# 決定的 256 エントリの 64-bit Gear ハッシュテーブル
_GEAR_TABLE = tuple(
    int.from_bytes(hashlib.sha256(f"dfs-fastcdc-gear-{i}".encode("ascii")).digest()[:8], "big")
    for i in range(256)
)


def _mask_for_bits(bits: int) -> int:
    if bits <= 0:
        return 0
    return ((1 << bits) - 1) << (64 - bits)


def find_cdc_cut(
    buf: memoryview | bytes,
    min_size: int = DEFAULT_CDC_MIN_BYTES,
    avg_size: int = DEFAULT_CDC_AVG_BYTES,
    max_size: int = DEFAULT_CDC_MAX_BYTES,
) -> int:
    """``buf`` 内の最初の FastCDC 分割位置（バイト長）を返す。"""
    n = len(buf)
    if n <= min_size:
        return n
    limit = min(n, max_size)
    normal_point = min(limit, avg_size)

    avg_bits = max(1, (avg_size.bit_length() - 1))
    mask_s = _mask_for_bits(min(63, avg_bits + 1))
    mask_l = _mask_for_bits(max(1, avg_bits - 1))

    gear_table = _GEAR_TABLE
    mask64 = 0xFFFFFFFFFFFFFFFF
    fp = 0

    i = min_size
    while i < normal_point:
        fp = ((fp << 1) + gear_table[buf[i]]) & mask64
        if not (fp & mask_s):
            return i + 1
        i += 1

    while i < limit:
        fp = ((fp << 1) + gear_table[buf[i]]) & mask64
        if not (fp & mask_l):
            return i + 1
        i += 1

    return limit


def iter_cdc_chunks(
    source: BinaryIO,
    *,
    min_size: int = DEFAULT_CDC_MIN_BYTES,
    avg_size: int = DEFAULT_CDC_AVG_BYTES,
    max_size: int = DEFAULT_CDC_MAX_BYTES,
) -> Iterator[bytes]:
    """ストリームから FastCDC で可変長チャンクを順次生成する。"""
    if min_size <= 0 or avg_size < min_size or max_size < avg_size:
        raise ValueError("Invalid CDC sizes: require 0 < min_size <= avg_size <= max_size")

    buf = bytearray()
    eof = False
    while True:
        while not eof and len(buf) < max_size:
            raw = source.read(max_size - len(buf))
            if not raw:
                eof = True
                break
            buf.extend(raw)

        if not buf:
            break

        if eof and len(buf) <= min_size:
            yield bytes(buf)
            buf.clear()
            break

        cut = find_cdc_cut(memoryview(buf), min_size=min_size, avg_size=avg_size, max_size=max_size)
        yield bytes(buf[:cut])
        del buf[:cut]

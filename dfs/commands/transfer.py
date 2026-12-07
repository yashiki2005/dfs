"""File listing, transfer, sync, pull, import, mount, and filesystem subcommands."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from dfs.commands import _cm
from dfs.i18n import _


def cmd_history(args: argparse.Namespace) -> int:
    """L2 の署名済み L4 ログ履歴を表示する。"""
    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    remote = _cm._resolve_remote(store, name)
    path = ("/" + sub.lstrip("/")) if sub else remote.path
    if not path:
        raise _cm.UsageError(
            "history にはパスが必要です（例: dfscli history remote:/example.com/alice）"
        )
    client = _cm.cli_mod.RemoteRegistryClient(remote.registry_urls())
    try:
        rows = client.history(path, limit=args.limit)
    except Exception as e:  # noqa: BLE001
        raise _cm.UsageError(f"history の取得に失敗しました: {e}") from e
    for row in rows:
        print(
            f"v{row.get('version', '?'):<6} {row.get('timestamp', '?')} "
            f"{str(row.get('entry_hash', ''))[:16]}"
        )
    return 0


def cmd_ls(args: argparse.Namespace) -> int:
    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    node = _cm.open_remote(_cm._resolve_remote(store, name), create=True)
    for e in _cm._rel_entries(node, _cm._norm_prefix(sub)):
        if e["type"] == "dir":
            print(e["rel"] + "/")
        else:
            print(e["rel"])
    return 0


def cmd_lsd(args: argparse.Namespace) -> int:
    """リモートの直下にあるディレクトリだけを一覧する。"""
    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    node = _cm.open_remote(_cm._resolve_remote(store, name), create=True)
    for e in _cm._rel_entries(node, _cm._norm_prefix(sub)):
        if e["type"] == "dir":
            print(e["rel"] + "/")
    return 0


def cmd_lsl(args: argparse.Namespace) -> int:
    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    node = _cm.open_remote(_cm._resolve_remote(store, name), create=True)
    head_ts: Optional[int] = None
    try:
        head = node.l4.sync_head(node.registry)
        if head and isinstance(head.get("payload"), dict):
            ts = head["payload"].get("timestamp")
            if isinstance(ts, (int, float)):
                head_ts = int(ts)
    except Exception:
        head_ts = None
    work_tree = getattr(getattr(node, "clayfs", None), "work_tree", None)
    for e in _cm._rel_entries(node, _cm._norm_prefix(sub)):
        rel = e["rel"] + ("/" if e["type"] == "dir" else "")
        size = e.get("size", 0)
        ts_val = head_ts
        if work_tree is not None:
            local_item = work_tree / e["path"]
            if local_item.exists() and not local_item.is_symlink():
                try:
                    ts_val = int(local_item.stat().st_mtime)
                except OSError:
                    pass
        ts_str = (
            time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts_val))
            if ts_val is not None
            else "-"
        )
        print(f"{size:>12}  {ts_str}  {rel}")
    return 0


def cmd_lsjson(args: argparse.Namespace) -> int:
    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    node = _cm.open_remote(_cm._resolve_remote(store, name), create=True)
    rows = []
    for e in _cm._all_entries(node, _cm._norm_prefix(sub)):
        row = {
            "Path": e["path"],
            "Name": e["path"].rsplit("/", 1)[-1],
            "Size": int(e.get("size", 0)),
            "IsDir": e["type"] == "dir",
            "Type": e["type"],
            "WireId": e.get("wire_id", ""),
            "Chunks": e.get("chunks", []),
        }
        rows.append(row)
    print(json.dumps(rows, ensure_ascii=False, indent=2))
    return 0


def cmd_size(args: argparse.Namespace) -> int:
    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    node = _cm.open_remote(_cm._resolve_remote(store, name), create=True)
    files = [e for e in _cm._all_entries(node, _cm._norm_prefix(sub)) if e["type"] == "file"]
    total = sum(int(e.get("size", 0)) for e in files)
    print(f"Total objects: {len(files)}")
    print(f"Total size: {total} ({_cm._human_size(total)})")
    unique_chunks = {
        chunk["wire_id"]
        for entry in files
        for chunk in (entry.get("chunks") or [entry])
    }
    print(f"Unique chunks (wire_id): {len(unique_chunks)}")
    return 0


def cmd_cat(args: argparse.Namespace) -> int:
    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    if not sub:
        raise _cm.UsageError("cat にはファイルのパスが必要です（例: remote:dir/file.txt）")
    node = _cm.open_remote(_cm._resolve_remote(store, name), create=True)
    try:
        iter_fn = getattr(node, "iter_remote", None)
        if callable(iter_fn):
            for chunk in iter_fn(sub):
                _cm.sys.stdout.buffer.write(chunk)
        else:
            _cm.sys.stdout.buffer.write(node.read_remote(sub))
    except (FileNotFoundError, IsADirectoryError, NotADirectoryError) as e:
        raise _cm.UsageError(str(e)) from e
    _cm.sys.stdout.buffer.flush()
    return 0


def _print_plan(action: str, items: List[str], dry_run: bool) -> None:
    head = "[dfscli] " + ("(dry-run) " if dry_run else "")
    print(_("{head}{action}: {count} 件").format(head=head, action=action, count=len(items)), file=_cm.sys.stderr)
    if dry_run:
        for i in items[:40]:
            print(f"  {i}", file=_cm.sys.stderr)
        if len(items) > 40:
            print(f"  ... ほか {len(items) - 40} 件", file=_cm.sys.stderr)


def cmd_copy(args: argparse.Namespace) -> int:
    """ローカルのファイルをリモートへ足す（リモートにしかないものは残す）。

    変更が無ければ版を作らない（rclone と同じく冪等）。判定は大きさを先に見て、
    ``--checksum size|crc32|sha1|plain_id`` で変更検出方法を選ぶ。
    """
    store = _cm.RemoteStore()
    name, sub = _cm.split_remote_spec(args.dest, args.remote_name)
    remote = store.get(name)
    _cm._require_writable(remote)
    prefix = _cm._norm_prefix(sub)
    path_filter = _cm._path_filter(args)
    local = _cm._filter_local(_cm._collect_local(Path(args.src)), path_filter)
    if not local:
        print("[dfscli] コピーするファイルがありません", file=_cm.sys.stderr)
        return 0

    node = _cm.open_remote(remote, create=True)
    _cm.refresh_cache(node)
    writes, _deletes, unchanged = _cm.plan_changes(
        node, prefix, local, checksum=args.checksum, path_filter=path_filter
    )

    plan = [
        f"{kind:6} {src} -> {remote.name}:{path}"
        for path, src, kind in writes
    ] + [f"same   {remote.name}:{path}" for path in unchanged][:0]
    _print_plan("copy", plan, args.dry_run)
    if args.dry_run:
        return 0
    if not writes:
        print(
            f"[dfscli] copy: 変更なし（{len(unchanged)} ファイルが同じ）。新しい版は作りません",
            file=_cm.sys.stderr,
        )
        return 0

    _cm.apply_writes(node, writes)
    t0 = time.perf_counter()
    log_env, sent = _cm._push(node, remote)
    ms = (time.perf_counter() - t0) * 1000.0
    print(
        f"[dfscli] copy OK -> v{log_env['payload']['version']} "
        f"| 追加/更新 {len(writes)} 件（同じ {len(unchanged)} 件） | sent={sent} B | {ms:.1f} ms"
    )
    return 0


def cmd_copyto(args: argparse.Namespace) -> int:
    """ローカルの 1 ファイルを、リモートの指定パスへそのまま置く。"""
    store = _cm.RemoteStore()
    name, sub = _cm.split_remote_spec(args.dest, args.remote_name)
    remote = store.get(name)
    _cm._require_writable(remote)
    if not sub:
        raise _cm.UsageError("copyto の宛先にはファイル名が必要です（例: remote:dir/name.txt）")
    src = Path(args.src).expanduser()
    if not src.is_file():
        raise _cm.UsageError(f"Local file does not exist: {src}")

    _print_plan("copyto", [f"{src} -> {remote.name}:{sub}"], args.dry_run)
    if args.dry_run:
        return 0

    node = _cm.open_remote(remote, create=True)
    _cm.refresh_cache(node)
    writes, _deletes, unchanged = _cm.plan_changes(node, "", {sub: src}, checksum=args.checksum)
    if not writes:
        print(
            f"[dfscli] copyto: 変更なし（{sub} は同じ）。新しい版は作りません",
            file=_cm.sys.stderr,
        )
        return 0
    _cm.apply_writes(node, writes)

    log_env, sent = _cm._push(node, remote)
    print(
        f"[dfscli] copyto OK -> v{log_env['payload']['version']} "
        f"| {sub} | sent={sent} B"
    )
    return 0


def _read_archive_meta_if_bundle(meta_path: Path) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    if (
        isinstance(data, dict)
        and data.get("schema") == _cm.ARCHIVE_SCHEMA
        and isinstance(data.get("chunks"), list)
    ):
        return data
    return None


def _detect_archive_bundle_in_tree(files: Dict[str, Path]) -> Optional[Path]:
    """展開済み tar 内に DFS archive bundle (`meta.json`) が含まれるか判定する。"""
    matches: List[Path] = []
    for rel, path in files.items():
        if Path(rel).name != "meta.json":
            continue
        if _read_archive_meta_if_bundle(path) is not None:
            matches.append(path.parent)
    if len(matches) > 1:
        raise _cm.UsageError(
            "アーカイブ内に複数の DFS archive bundle (meta.json) が含まれています"
        )
    return matches[0] if matches else None


def _detect_archive_bundle_dir(directory: Path) -> Path:
    """ディレクトリ内から DFS archive bundle を探す。"""
    direct = directory / "meta.json"
    if direct.is_file() and _read_archive_meta_if_bundle(direct) is not None:
        return directory
    matches: List[Path] = []
    for child in sorted(directory.iterdir()):
        if not child.is_dir():
            continue
        meta_path = child / "meta.json"
        if meta_path.is_file() and _read_archive_meta_if_bundle(meta_path) is not None:
            matches.append(child)
    if len(matches) > 1:
        raise _cm.UsageError(
            f"ディレクトリ内に複数の DFS archive bundle が含まれています: {directory}"
        )
    if not matches:
        raise _cm.UsageError(
            f"DFS archive bundle (meta.json) が見つかりません: {directory}"
        )
    return matches[0]


def _scan_extracted_tree(root: Path) -> Tuple[Dict[str, Path], set]:
    """展開済みディレクトリから通常ファイルと空ディレクトリを含む一覧を作る。"""
    files: Dict[str, Path] = {}
    dirs = set()
    if not root.exists():
        return files, dirs
    for current, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(
            d for d in dirnames if d != ".DS_Store" and not d.startswith("._")
        )
        cur_path = Path(current)
        rel_dir = cur_path.relative_to(root)
        if rel_dir != Path("."):
            dirs.add(rel_dir.as_posix())
        for fname in sorted(filenames):
            if fname == ".DS_Store" or fname.startswith("._"):
                continue
            fpath = cur_path / fname
            if fpath.is_file():
                rel = fpath.relative_to(root).as_posix()
                files[rel] = fpath
    return files, dirs


def _resolve_import_bundle_secret(args: argparse.Namespace, remote: _cm.Remote) -> str:
    secret = getattr(args, "source_secret", None) or remote.secret
    if not secret and not getattr(args, "no_prompt", False):
        secret = _cm.prompt_secret(
            "archive の tree_secret: ", "archive の tree_secret（確認）: "
        )
    if not secret:
        raise _cm.UsageError(
            "DFS archive bundle の復号には --source-secret"
            "（または宛先リモートの secret）が必要です"
        )
    return secret


def cmd_import(args: argparse.Namespace) -> int:
    """tar アーカイブまたは DFS archive bundle をリモートへインポートする。

    - 通常の tar / tar.gz / tar.xz / tar.bz2: 通常ファイルとディレクトリを 1 版として反映する。
    - `dfscli archive create` で作った bundle（フォルダまたは tar.gz 等に固めたもの）:
      署名を検証・復号して 1 版として取り込む。

    既存のリモートにしかないファイルは削除しない（copy と同じ追加・更新）。
    """
    if args.strip_components < 0:
        raise _cm.UsageError("--strip-components は 0 以上にしてください")
    store = _cm.RemoteStore()
    name, sub = _cm.split_remote_spec(args.dest, args.remote_name)
    remote = store.get(name)
    _cm._require_writable(remote)
    prefix = _cm._norm_prefix(sub)
    archive = Path(args.archive).expanduser()
    if not archive.exists():
        raise _cm.UsageError(f"インポート対象がありません: {archive}")

    with tempfile.TemporaryDirectory(prefix="dfs_import_") as tmp:
        tmp_path = Path(tmp)
        bundle_dir: Optional[Path] = None
        if archive.is_dir():
            bundle_dir = _detect_archive_bundle_dir(archive)
        elif archive.is_file():
            staging = tmp_path / "extract"
            staging.mkdir()
            try:
                files, dirs = _cm._extract_tar_safely(
                    archive, staging, args.strip_components
                )
            except (_cm.UsageError, tarfile.TarError, OSError):
                par2_index = archive.with_name(f"{archive.name}.par2")
                if not (par2_index.is_file() and _cm.find_par2_binary()):
                    raise
                try:
                    repaired = _cm.repair_with_par2(
                        archive, par2_index, tmp_path / "par2_repair"
                    )
                except _cm.ArchiveError as e:
                    raise _cm.UsageError(
                        f"tar が破損しており par2 での修復にも失敗しました: {e}"
                    ) from e
                print(
                    f"[dfscli] import: アーカイブの破損を検出し、par2 で修復しました: "
                    f"{archive.name}",
                    file=_cm.sys.stderr,
                )
                staging_repaired = tmp_path / "extract_repaired"
                staging_repaired.mkdir()
                files, dirs = _cm._extract_tar_safely(
                    repaired, staging_repaired, args.strip_components
                )
            bundle_dir = _detect_archive_bundle_in_tree(files)
        else:
            raise _cm.UsageError(f"ファイルまたはディレクトリではありません: {archive}")

        if bundle_dir is not None:
            exp_pub = getattr(args, "root_pubkey", None)
            exp_fp = getattr(args, "root_fingerprint", None)
            allow_embedded = bool(getattr(args, "allow_embedded_root", False))
            if exp_pub:
                pub_p = Path(exp_pub).expanduser()
                if pub_p.is_file():
                    exp_pub = pub_p.read_text(encoding="utf-8").strip()
            if not exp_pub and not exp_fp and not allow_embedded:
                if getattr(remote, "root_pubkey", ""):
                    exp_pub = str(remote.root_pubkey).strip()
                else:
                    raise _cm.UsageError(
                        "DFS archive bundle の import には --root-pubkey または --root-fingerprint が必要です"
                        "（自己整合性のみ確認する場合は --allow-embedded-root を指定してください）"
                    )
            secret = _resolve_import_bundle_secret(args, remote)
            restored = tmp_path / "restored"
            try:
                _cm.extract_bundle(
                    bundle_dir,
                    restored,
                    secret,
                    expected_root_pubkey=exp_pub,
                    expected_root_fingerprint=exp_fp,
                )
            except Exception as e:  # noqa: BLE001
                raise _cm.UsageError(
                    f"DFS archive bundle の展開・検証に失敗しました: {e}"
                ) from e
            files, dirs = _scan_extracted_tree(restored)

        if not files and not dirs:
            print(f"[dfscli] import: インポートするものがありません: {archive}")
            return 0

        node = _cm.open_remote(remote, create=True)
        _cm.refresh_cache(node)
        remote_files = _cm._remote_file_paths(node)
        remote_dirs = _cm._remote_dir_paths(node)
        target_files = {_cm._join_prefix(prefix, rel) for rel in files}
        target_dirs = {_cm._join_prefix(prefix, rel) for rel in dirs}
        file_dir_conflicts = sorted(target_files & remote_dirs)
        dir_file_conflicts = sorted(target_dirs & remote_files)
        if file_dir_conflicts or dir_file_conflicts:
            detail = ", ".join(file_dir_conflicts + dir_file_conflicts[:5])
            raise _cm.UsageError(f"ファイルとディレクトリが衝突します: {detail}")

        # staging を再走査せず、安全展開で確定したファイルだけを使う。
        local = files
        writes, _deletes, unchanged = _cm.plan_changes(
            node, prefix, local, checksum="plain_id"
        )
        new_dirs = sorted(
            rel for rel in dirs
            if _cm._join_prefix(prefix, rel) not in remote_dirs
        )
        plan = (
            [f"{kind:6} {name}:{path}" for path, _src, kind in writes]
            + [f"mkdir  {name}:{_cm._join_prefix(prefix, rel)}/" for rel in new_dirs]
        )
        _print_plan("import", plan, args.dry_run)
        if args.dry_run:
            return 0
        if not writes and not new_dirs:
            print(
                f"[dfscli] import: 変更なし（{len(unchanged)} ファイルが同じ）。"
                "新しい版は作りません",
                file=_cm.sys.stderr,
            )
            return 0

        _cm.apply_writes(node, writes)
        for rel in new_dirs:
            target = _cm._tree_path(node, _cm._join_prefix(prefix, rel))
            try:
                target.mkdir(parents=True, exist_ok=True)
            except OSError as e:
                raise _cm.UsageError(f"ディレクトリを作成できません: {rel}: {e}") from e

        log_env, sent = _cm._push(node, remote)
        print(
            f"[dfscli] import OK -> v{log_env['payload']['version']} "
            f"| files={len(writes)} dirs={len(new_dirs)} same={len(unchanged)} "
            f"| sent={sent} B"
        )
    return 0


cmd_import_tar = cmd_import


def _find_macfuse_library() -> Optional[Path]:
    """macOS で利用可能な macFUSE のライブラリパスを返す。"""
    candidates = (
        Path("/usr/local/lib/libfuse.2.dylib"),
        Path("/usr/local/lib/libfuse.dylib"),
        Path("/Library/Frameworks/macFUSE.framework/macFUSE"),
    )
    for path in candidates:
        if path.is_file():
            return path
    return None


def _find_fuse_t_library() -> Optional[Path]:
    """macOS で利用可能な fuse-t のライブラリパスを返す。"""
    candidates = (
        Path("/usr/local/lib/libfuse-t.dylib"),
        *sorted(Path("/Library/Application Support/fuse-t/lib").glob("libfuse-t-*.dylib")),
    )
    for path in candidates:
        if path.is_file():
            return path
    return None


def _configure_fuse_library(explicit: Optional[str] = None) -> None:
    """FUSE ライブラリパスを環境変数 FUSE_LIBRARY_PATH に設定する。"""
    if explicit:
        os.environ["FUSE_LIBRARY_PATH"] = str(Path(explicit).expanduser())
        return
    if _cm.sys.platform != "darwin":
        return
    env_path = os.environ.get("FUSE_LIBRARY_PATH", "")
    if env_path and Path(env_path).is_file():
        return
    macfuse_path = _find_macfuse_library()
    if macfuse_path:
        os.environ["FUSE_LIBRARY_PATH"] = str(macfuse_path)
        return
    fuse_t_path = _find_fuse_t_library()
    if fuse_t_path:
        os.environ["FUSE_LIBRARY_PATH"] = str(fuse_t_path)
        return
    raise _cm.UsageError(
        "マウント機能には macFUSE または fuse-t が必要です。"
        "macOS では macFUSE または fuse-t をインストールしてください"
    )


def _mount_candidates_darwin(
    backend_preference: str = "auto",
    explicit_library: Optional[str] = None,
) -> list[tuple[str, Path, Optional[str]]]:
    """macOS で試行する (label, lib_path, backend_option) の一覧を返す。

    既定 (auto):
    1. macFUSE (backend=fskit)
    2. fuse-t
    3. macFUSE (通常マウント)
    """
    if explicit_library:
        explicit_path = Path(explicit_library).expanduser()
        if not explicit_path.is_file():
            raise _cm.UsageError(f"--fuse-library が見つかりません: {explicit_path}")
        backend_opt = "fskit" if backend_preference == "fskit" else None
        return [("explicit", explicit_path, backend_opt)]

    macfuse_path = _find_macfuse_library()
    fuse_t_path = _find_fuse_t_library()

    candidates: list[tuple[str, Path, Optional[str]]] = []
    if backend_preference == "fskit":
        if macfuse_path:
            candidates.append(("macFUSE (fskit)", macfuse_path, "fskit"))
        else:
            raise _cm.UsageError("macFUSE が見つからないため fskit バックエンドを使用できません")
    elif backend_preference == "fuse-t":
        if fuse_t_path:
            candidates.append(("fuse-t", fuse_t_path, None))
        else:
            raise _cm.UsageError("fuse-t がインストールされていません")
    elif backend_preference == "macfuse":
        if macfuse_path:
            candidates.append(("macFUSE", macfuse_path, None))
        else:
            raise _cm.UsageError("macFUSE がインストールされていません")
    else:  # auto
        if macfuse_path:
            candidates.append(("macFUSE (fskit)", macfuse_path, "fskit"))
        if fuse_t_path:
            candidates.append(("fuse-t", fuse_t_path, None))
        if macfuse_path:
            candidates.append(("macFUSE", macfuse_path, None))

    if not candidates:
        raise _cm.UsageError(
            "マウント機能には macFUSE または fuse-t が必要です。"
            "macOS では macFUSE または fuse-t をインストールしてください"
        )
    return candidates


def cmd_mount(args: argparse.Namespace) -> int:
    """リモートのサブツリーを FUSE でローカルにマウントする。

    macOS では macFUSE (backend=fskit) -> fuse-t -> macFUSE (通常) の順で試行する。
    作業ツリーを FUSE に公開し、flush / fsync / unmount 時に DFS へ push する。
    """
    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    remote = store.get(name)
    from dfs.dokan_mount import is_windows_drive_mountpoint

    raw_mountpoint = str(args.mountpoint).strip()
    is_win_drive = _cm.sys.platform == "win32" and is_windows_drive_mountpoint(raw_mountpoint)
    mountpoint = Path(raw_mountpoint).expanduser()
    if not is_win_drive:
        if not mountpoint.exists():
            mountpoint.mkdir(parents=True, exist_ok=True)
        if not mountpoint.is_dir():
            raise _cm.UsageError(f"マウントポイントがディレクトリではありません: {mountpoint}")

    lazy_mode = bool(getattr(args, "lazy", False))
    node = _cm.open_remote(remote, create=True)

    lazy_fetcher = None
    if lazy_mode:
        import re as _re
        from dfs.lazy_mount import (
            DEFAULT_LAZY_CACHE_BYTES,
            DEFAULT_PREFETCH_CHUNKS,
            LazyChunkCache,
            LazyChunkFetcher,
            LazyTreeFuse,
            parse_byte_size,
        )
        from dfs.paths import cache_dir as _dfs_cache_dir

        raw_cache_size = getattr(args, "cache_size", None)
        try:
            cache_max_bytes = (
                parse_byte_size(raw_cache_size)
                if raw_cache_size is not None
                else DEFAULT_LAZY_CACHE_BYTES
            )
        except ValueError as e:
            raise _cm.UsageError(str(e)) from e

        raw_prefetch = getattr(args, "prefetch", None)
        prefetch_chunks = (
            max(0, int(raw_prefetch))
            if raw_prefetch is not None
            else DEFAULT_PREFETCH_CHUNKS
        )

        raw_cache_dir = getattr(args, "cache_dir", None)
        if raw_cache_dir:
            lazy_cache_path = Path(raw_cache_dir).expanduser()
        else:
            safe_name = _re.sub(r"[^A-Za-z0-9._-]+", "_", name) or "default"
            lazy_cache_path = _dfs_cache_dir() / "lazy" / safe_name

        entries = node.list_remote()
        lazy_cache = LazyChunkCache(lazy_cache_path, max_bytes=cache_max_bytes)
        effective_read_only = bool(args.read_only or remote.read_only)

        def _fetch_grouped_with_session(wanted):
            with node.read_ost.session():
                return node.read_builder._fetch_grouped(wanted)

        lazy_fetcher = LazyChunkFetcher(
            _fetch_grouped_with_session,
            node.read_builder.crypto.unpack_chunk,
            lazy_cache,
            default_store=node.read_builder.default_store,
        )

        overlay_dir = None if effective_read_only else (lazy_cache_path / "overlay")

        def flush_lazy_to_dfs(ov_dir: Path, deleted_paths: set) -> None:
            log_env, sent = _cm._push_overlay(
                node,
                remote,
                entries,
                ov_dir,
                sorted(deleted_paths),
                sub_path=sub,
            )
            print(
                f"[dfscli] lazy mount flush -> v{log_env['payload']['version']} "
                f"| sent={sent} B",
                file=_cm.sys.stderr,
            )

        operations = LazyTreeFuse(
            entries,
            lazy_fetcher,
            sub_path=sub,
            prefetch_chunks=prefetch_chunks,
            read_only=effective_read_only,
            overlay_dir=overlay_dir,
            flush_callback=None if effective_read_only else flush_lazy_to_dfs,
            sync_delay=0.5,
        )
    else:
        _cm.refresh_cache(node)

        def flush_to_dfs() -> None:
            log_env, sent = _cm._push(node, remote)
            print(
                f"[dfscli] mount flush -> v{log_env['payload']['version']} "
                f"| sent={sent} B",
                file=_cm.sys.stderr,
            )

        effective_read_only = bool(args.read_only or remote.read_only)
        backend_pref = getattr(args, "backend", "auto") or "auto"
        if _cm.sys.platform == "win32" and backend_pref in ("auto", "dokan"):
            from dfs.dokan_mount import DOKAN_SUCCESS, mount_dokan

            target_mp = raw_mountpoint.rstrip("\\/") + "\\" if is_win_drive else str(mountpoint)
            try:
                rc = mount_dokan(
                    node.clayfs.work_tree,
                    target_mp,
                    flush_to_dfs,
                    volname=f"dfs-{name}",
                    read_only=effective_read_only,
                    debug=bool(args.debug),
                    sync_delay=0.5,
                    dokan_library=getattr(args, "fuse_library", None),
                )
            except (FileNotFoundError, OSError, RuntimeError) as e:
                raise _cm.UsageError(f"Dokan マウントに失敗しました: {e}") from e
            if rc != DOKAN_SUCCESS:
                raise _cm.UsageError(f"Dokan マウントがエラー終了しました (code={rc})")
            return 0

        try:
            from dfs.fuse_mount import LocalTreeFuse
        except ImportError as e:  # pragma: no cover - 依存環境
            raise _cm.UsageError(
                "mount には fusepy と macFUSE / fuse-t / FUSE が必要です "
                "(pip install 'dfs[fuse]')"
            ) from e

        operations = LocalTreeFuse(
            node.clayfs.work_tree,
            flush_to_dfs,
            read_only=effective_read_only,
            sync_delay=0.5,
        )

    backend_pref = getattr(args, "backend", "auto") or "auto"
    if _cm.sys.platform == "darwin":
        candidates = _mount_candidates_darwin(backend_pref, getattr(args, "fuse_library", None))
    else:
        _configure_fuse_library(getattr(args, "fuse_library", None))
        candidates = [("FUSE", Path(os.environ.get("FUSE_LIBRARY_PATH", "/usr/lib/libfuse.so")), None)]

    base_options = {
        "fsname": f"dfs:{name}:{node.sub_path}",
        "volname": f"dfs-{name}",
        "foreground": True,
        "nothreads": not lazy_mode,
    }
    if args.allow_other:
        base_options["allow_other"] = True
    if effective_read_only:
        base_options["ro"] = True
    if args.debug:
        base_options["debug"] = True

    import importlib
    last_error: Optional[Exception] = None
    mounted_successfully = False

    try:
        for idx, (label, lib_path, backend_opt) in enumerate(candidates):
            options = dict(base_options)
            if backend_opt:
                options["backend"] = backend_opt
            os.environ["FUSE_LIBRARY_PATH"] = str(lib_path)
            try:
                import fuse
                importlib.reload(fuse)
                from fuse import FUSE
            except (ImportError, OSError) as e:
                last_error = e
                continue

            try:
                mounted_successfully = True
                FUSE(operations, str(mountpoint), **options)
                break
            except KeyboardInterrupt:
                print("\n[dfscli] mount を終了します", file=_cm.sys.stderr)
                break
            except Exception as e:
                mounted_successfully = False
                last_error = e
                if idx + 1 < len(candidates):
                    print(
                        f"[dfscli] {label} でのマウントに失敗しました ({e})。次の候補を試します...",
                        file=_cm.sys.stderr,
                    )
                continue
    finally:
        operations.destroy("/")

    if not mounted_successfully and last_error is not None:
        raise _cm.UsageError(
            f"FUSE マウントに失敗しました: {last_error}"
        )
    return 0


def cmd_mv(args: argparse.Namespace) -> int:
    """リモート内でファイルまたはディレクトリを移動・改名する。

    移動は作業ツリー上の rename として行い、最後に 1 版だけ push する。宛先が
    既に存在する場合は既定で拒否する。ファイル同士の置換だけは ``--overwrite``
    で許可する（ディレクトリの merge は行わない）。
    """
    store = _cm.RemoteStore()
    src_name, src_sub = _cm.split_remote_spec(args.src, args.remote_name)
    dst_name, dst_sub = _cm.split_remote_spec(args.dst, args.remote_name)
    if src_name != dst_name:
        raise _cm.UsageError("mv は同じリモート内だけで使えます（別リモート間は copy + rm）")

    src = _cm._norm_prefix(src_sub)
    dst = _cm._norm_prefix(dst_sub)
    if not src or not dst:
        raise _cm.UsageError("mv には移動元と移動先のパスが必要です（例: remote:old remote:new）")
    if src == dst:
        print(f"[dfscli] mv: 移動元と移動先が同じです（{src_name}:{src}）", file=_cm.sys.stderr)
        return 0

    remote = store.get(src_name)
    _cm._require_writable(remote)
    node = _cm.open_remote(remote, create=True)
    _cm.refresh_cache(node)

    files = _cm._remote_file_paths(node)
    dirs = _cm._remote_dir_paths(node)
    if src in files:
        src_kind = "file"
    elif src in dirs:
        src_kind = "dir"
    else:
        raise _cm.UsageError(f"{src_name}:{src} は見つかりません")

    if src_kind == "dir" and dst.startswith(src + "/"):
        raise _cm.UsageError("ディレクトリを自分自身の下へ移動することはできません")

    dst_kind = "file" if dst in files else ("dir" if dst in dirs else None)
    if dst_kind is not None:
        if not (src_kind == "file" and dst_kind == "file" and args.overwrite):
            raise _cm.UsageError(
                f"移動先 {src_name}:{dst} は既に存在します"
                + ("（ファイル同士なら --overwrite で置換できます）" if src_kind == "file" else "")
            )

    _print_plan(
        "mv",
        [f"{src_name}:{src}{'/' if src_kind == 'dir' else ''} -> "
         f"{src_name}:{dst}{'/' if src_kind == 'dir' else ''}"],
        args.dry_run,
    )
    if args.dry_run:
        return 0

    src_path = _cm._tree_path(node, src)
    dst_path = _cm._tree_path(node, dst)
    try:
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        if dst_kind == "file":
            os.replace(src_path, dst_path)
        else:
            src_path.rename(dst_path)
    except OSError as e:
        raise _cm.UsageError(f"移動に失敗しました: {e}") from e

    log_env, sent = _cm._push(node, remote)
    print(
        f"[dfscli] mv OK -> v{log_env['payload']['version']} "
        f"| {src} -> {dst} | sent={sent} B"
    )
    return 0


def _local_watch_signature(src_dir: Path, path_filter: Any) -> Tuple[Tuple[str, int, int], ...]:
    """ローカルディレクトリの変更検知用軽量シグネチャ（相対パス, サイズ, mtime_ns）。"""
    local = _cm._filter_local(_cm._collect_local(src_dir), path_filter)
    items: List[Tuple[str, int, int]] = []
    for rel, path in sorted(local.items()):
        try:
            st = path.stat()
            items.append((rel, int(st.st_size), int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9)))))
        except OSError:
            items.append((rel, -1, -1))
    return tuple(items)


def _sync_once(
    node: _cm.DFSNode,
    remote: _cm.Remote,
    prefix: str,
    src_dir: Path,
    path_filter: Any,
    *,
    checksum: str,
    delete: bool,
    dry_run: bool,
) -> bool:
    local = _cm._filter_local(_cm._collect_local(src_dir), path_filter)
    _cm.refresh_cache(node)
    writes, deletes, unchanged = _cm.plan_changes(
        node, prefix, local, checksum=checksum, path_filter=path_filter
    )
    if not delete:
        deletes = []

    plan = ([f"add    {remote.name}:{path}" for path, _src, kind in writes if kind == "add"]
            + [f"update {remote.name}:{path}" for path, _src, kind in writes if kind == "update"]
            + [f"delete {remote.name}:{path}" for path in deletes])
    if not plan:
        print(
            f"[dfscli] sync: 変更なし（{len(unchanged)} ファイルが同じ）。新しい版は作りません",
            file=_cm.sys.stderr,
        )
        return False
    _print_plan("sync", plan, dry_run)
    if dry_run:
        return True

    _cm.apply_writes(node, writes)
    if deletes:
        _cm.apply_deletes(node, deletes)

    log_env, sent = _cm._push(node, remote)
    n_add = sum(1 for _p, _s, k in writes if k == "add")
    n_upd = sum(1 for _p, _s, k in writes if k == "update")
    print(
        f"[dfscli] sync OK -> v{log_env['payload']['version']} "
        f"| add={n_add} update={n_upd} delete={len(deletes)} "
        f"| same={len(unchanged)} | sent={sent} B"
    )
    return True


def cmd_sync(args: argparse.Namespace) -> int:
    """リモートの指定パスを、ローカルディレクトリと完全に一致させる。

    既定では追加と更新だけを行う。``--delete`` を付けると、リモートにしかない
    ものも消す。変更が無ければ版を作らない。``--watch`` でローカル変更を監視し
    デバウンス後に自動 push する。
    """
    store = _cm.RemoteStore()
    name, sub = _cm.split_remote_spec(args.dest, args.remote_name)
    remote = store.get(name)
    _cm._require_writable(remote)
    prefix = _cm._norm_prefix(sub)
    src_dir = Path(args.src)
    path_filter = _cm._path_filter(args, src_root=src_dir)

    node = _cm.open_remote(remote, create=True)
    if getattr(args, "chunking", None):
        node.builder.chunking = str(args.chunking)
    _sync_once(
        node,
        remote,
        prefix,
        src_dir,
        path_filter,
        checksum=args.checksum,
        delete=bool(args.delete),
        dry_run=bool(args.dry_run),
    )
    if not getattr(args, "watch", False) or args.dry_run:
        return 0

    poll = max(0.2, float(getattr(args, "poll", 5) or 5))
    debounce = max(0.0, float(getattr(args, "debounce", 1.0) or 0.0))
    last_sig = _local_watch_signature(src_dir, path_filter)
    print(
        f"[dfscli] sync watch を開始します: {src_dir} -> {remote.name}:{prefix} "
        f"(poll={poll}s, debounce={debounce}s)",
        file=_cm.sys.stderr,
    )
    try:
        while True:
            time.sleep(poll)
            try:
                sig = _local_watch_signature(src_dir, path_filter)
                if sig == last_sig:
                    continue
                if debounce > 0:
                    deadline = time.monotonic() + debounce * 5
                    while time.monotonic() < deadline:
                        time.sleep(debounce)
                        next_sig = _local_watch_signature(src_dir, path_filter)
                        if next_sig == sig:
                            break
                        sig = next_sig
                _sync_once(
                    node,
                    remote,
                    prefix,
                    src_dir,
                    path_filter,
                    checksum=args.checksum,
                    delete=bool(args.delete),
                    dry_run=False,
                )
                last_sig = sig
            except Exception as e:  # noqa: BLE001 - 一時的な失敗では監視を止めない
                print(f"[dfscli] sync watch failed: {e}", file=_cm.sys.stderr)
                continue
    except KeyboardInterrupt:
        print("\n[dfscli] watch を終了します", file=_cm.sys.stderr)
    return 0


def cmd_collect(args: argparse.Namespace) -> int:
    """``share --workers N`` で各ワーカーが書き戻したサブツリーを一括回収する。"""
    import dataclasses as _dc
    import re as _re

    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    remote = store.get(name)
    base_wp = (getattr(args, "write_path", None) or sub or "out").strip().strip("/")
    share_path = remote.path or (_cm.resolve_path(remote) if remote.key else "")
    if not share_path:
        raise _cm.UsageError(f"Remote {remote.name!r} にサブツリーパスがありません")

    reg_client = _cm.cli_mod.RemoteRegistryClient(remote.registry_urls())
    rows = reg_client.list_paths().get("paths", [])
    prefix_path = f"{share_path.rstrip('/')}/{base_wp}-worker-"
    worker_rows: List[Tuple[int, str, str, int]] = []
    for row in rows:
        p = str(row.get("path") or "")
        if not p.startswith(prefix_path):
            continue
        tail = p[len(prefix_path) :]
        if "/" in tail or not _re.fullmatch(r"\d+", tail):
            continue
        idx = int(tail)
        head_ver = int(row.get("head_version") or 0)
        worker_rows.append((idx, f"worker-{idx}", p, head_ver))

    worker_rows.sort(key=lambda item: item[0])
    max_workers = int(getattr(args, "workers", 0) or 0)
    if max_workers > 0:
        worker_rows = [r for r in worker_rows if r[0] <= max_workers]

    if not worker_rows:
        raise _cm.UsageError(f"回収対象のワーカーパスが見つかりません: {prefix_path}*")

    dest_root = Path(args.dest).expanduser()
    dest_root.mkdir(parents=True, exist_ok=True)
    path_filter = _cm._path_filter(args)
    force = bool(getattr(args, "force", False))

    collected_workers = 0
    total_files = 0
    for _idx, label, w_path, head_ver in worker_rows:
        if head_ver <= 0:
            print(
                f"[dfscli] collect: {label} ({w_path}) はまだ書き込みがありません（スキップ）",
                file=_cm.sys.stderr,
            )
            continue
        w_remote = _dc.replace(
            remote,
            name=f"{remote.name}-{label}",
            path=w_path,
            key="",
            workdir="",
            read_only=True,
        )
        w_node = _cm.open_remote(w_remote, create=True)
        w_dest = dest_root / label
        ver, count = _pull_once(w_node, w_remote, "", w_dest, path_filter, force=force)
        print(f"[dfscli] collect: {label} <- v{ver} | {count} ファイル -> {w_dest}")
        collected_workers += 1
        total_files += count

    print(
        f"[dfscli] collect OK | {collected_workers} workers, {total_files} files -> {dest_root}"
    )
    return 0


def _pull_once(
    node: _cm.DFSNode,
    remote: _cm.Remote,
    prefix: str,
    dest: Path,
    path_filter: Any,
    *,
    force: bool = False,
) -> Tuple[int, int]:
    version = _cm.refresh_cache(node, force=force)
    work_root = node.clayfs.work_tree.resolve(strict=False)
    src_root = work_root if not prefix else work_root / prefix
    try:
        src_root.resolve(strict=False).relative_to(work_root)
    except ValueError as e:
        raise _cm.UsageError(f"Remote path escapes the work tree: {prefix!r}") from e
    if not src_root.exists():
        raise _cm.UsageError(f"Remote path does not exist: {remote.name}:{prefix}")

    dest.mkdir(parents=True, exist_ok=True)
    if src_root.is_file():
        rel_text = src_root.name
        if path_filter.allows(rel_text) and not src_root.is_symlink():
            target = _cm.safe_target(dest, rel_text, create_parents=True)
            _cm.copyfile_no_follow(src_root, target)
            return version, 1
        return version, 0
    count = 0
    for item in sorted(src_root.rglob("*")):
        rel = item.relative_to(src_root)
        if any(part in (".clayfs",) for part in rel.parts):
            continue
        if item.name in (".DS_Store",) or item.name.startswith("._"):
            continue
        if item.is_symlink():
            print(f"[dfscli] warning: skipping symlink: {item}", file=_cm.sys.stderr)
            continue
        rel_text = rel.as_posix()
        if not path_filter.allows(rel_text):
            continue
        try:
            target = _cm.safe_target(dest, rel_text, create_parents=True)
        except _cm.UnsafePathError as e:
            raise _cm.UsageError(f"Invalid pull destination: {rel_text!r} ({e})") from e
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        try:
            _cm.copyfile_no_follow(item, target)
        except _cm.UnsafePathError as e:
            raise _cm.UsageError(f"Refusing symlink write: {rel_text!r} ({e})") from e
        count += 1
    return version, count


def cmd_pull(args: argparse.Namespace) -> int:
    """リモートの指定パスを、ローカルディレクトリへ取り出す。"""
    store = _cm.RemoteStore()
    name, sub = _cm.split_remote_spec(args.src, args.remote_name)
    remote = store.get(name)
    prefix = _cm._norm_prefix(sub)
    node = _cm.open_remote(remote, create=True)
    path_filter = _cm._path_filter(args)
    dest = Path(args.dest).expanduser()

    version, count = _pull_once(
        node, remote, prefix, dest, path_filter, force=args.force
    )
    print(_("[dfscli] pull OK <- v{version} | {count} ファイル -> {dest}").format(version=version, count=count, dest=dest))
    if not getattr(args, "watch", False):
        return 0

    poll = max(1, int(getattr(args, "poll", 30) or 30))
    last_version = version
    try:
        while True:
            time.sleep(poll)
            try:
                latest = node.remote_version()
                if latest > last_version:
                    version, count = _pull_once(
                        node, remote, prefix, dest, path_filter, force=False
                    )
                    last_version = version
                    print(_("[dfscli] pull OK <- v{version} | {count} ファイル -> {dest}").format(version=version, count=count, dest=dest))
            except Exception as e:  # noqa: BLE001 - 一時的な通信断では終了しない
                print(f"[dfscli] watch poll failed: {e}", file=_cm.sys.stderr)
                continue
    except KeyboardInterrupt:
        print("\n[dfscli] watch を終了します", file=_cm.sys.stderr)
    return 0


def cmd_collect(args: argparse.Namespace) -> int:
    """``share --workers N`` で各ワーカーが書き戻したサブツリーを一括回収する。"""
    import dataclasses as _dc
    import re as _re

    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    remote = store.get(name)
    base_wp = (getattr(args, "write_path", None) or sub or "out").strip().strip("/")
    share_path = remote.path or (_cm.resolve_path(remote) if remote.key else "")
    if not share_path:
        raise _cm.UsageError(f"Remote {remote.name!r} にサブツリーパスがありません")

    reg_client = _cm.cli_mod.RemoteRegistryClient(remote.registry_urls())
    rows = reg_client.list_paths().get("paths", [])
    prefix_path = f"{share_path.rstrip('/')}/{base_wp}-worker-"
    worker_rows: List[Tuple[int, str, str, int]] = []
    for row in rows:
        p = str(row.get("path") or "")
        if not p.startswith(prefix_path):
            continue
        tail = p[len(prefix_path) :]
        if "/" in tail or not _re.fullmatch(r"\d+", tail):
            continue
        idx = int(tail)
        head_ver = int(row.get("head_version") or 0)
        worker_rows.append((idx, f"worker-{idx}", p, head_ver))

    worker_rows.sort(key=lambda item: item[0])
    max_workers = int(getattr(args, "workers", 0) or 0)
    if max_workers > 0:
        worker_rows = [r for r in worker_rows if r[0] <= max_workers]

    if not worker_rows:
        raise _cm.UsageError(f"回収対象のワーカーパスが見つかりません: {prefix_path}*")

    dest_root = Path(args.dest).expanduser()
    dest_root.mkdir(parents=True, exist_ok=True)
    path_filter = _cm._path_filter(args)
    force = bool(getattr(args, "force", False))

    collected_workers = 0
    total_files = 0
    for _idx, label, w_path, head_ver in worker_rows:
        if head_ver <= 0:
            print(
                f"[dfscli] collect: {label} ({w_path}) はまだ書き込みがありません（スキップ）",
                file=_cm.sys.stderr,
            )
            continue
        w_remote = _dc.replace(
            remote,
            name=f"{remote.name}-{label}",
            path=w_path,
            key="",
            workdir="",
            read_only=True,
        )
        w_node = _cm.open_remote(w_remote, create=True)
        w_dest = dest_root / label
        ver, count = _pull_once(w_node, w_remote, "", w_dest, path_filter, force=force)
        print(f"[dfscli] collect: {label} <- v{ver} | {count} ファイル -> {w_dest}")
        collected_workers += 1
        total_files += count

    print(
        f"[dfscli] collect OK | {collected_workers} workers, {total_files} files -> {dest_root}"
    )
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    """リモートの指定パスとローカルディレクトリを比べる。"""
    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    remote = store.get(name)
    prefix = _cm._norm_prefix(sub)
    node = _cm.open_remote(remote, create=True)

    remote_files = {
        e["path"][len(prefix) + 1 if prefix else 0:]: int(e.get("size", 0))
        for e in _cm._all_entries(node, prefix) if e["type"] == "file"
    }
    local_files = {}
    base = Path(args.local).expanduser()
    for rel, path in _cm._collect_local(base).items():
        local_files[rel] = path.stat().st_size

    only_remote = sorted(set(remote_files) - set(local_files))
    only_local = sorted(set(local_files) - set(remote_files))
    size_diff = sorted(
        rel for rel in set(remote_files) & set(local_files)
        if remote_files[rel] != local_files[rel]
    )

    for rel in only_remote:
        print(f"* {rel}: リモートにのみ存在")
    for rel in only_local:
        print(f"* {rel}: ローカルにのみ存在")
    for rel in size_diff:
        print(f"* {rel}: 大きさが違う (remote={remote_files[rel]} local={local_files[rel]})")

    if only_remote or only_local or size_diff:
        print(
            f"[dfscli] check: 一致しません "
            f"(remote のみ {len(only_remote)} / local のみ {len(only_local)} / 差 {len(size_diff)})"
        )
        return 1
    print(f"[dfscli] check: 一致しました（{len(remote_files)} ファイル）")
    return 0


def cmd_about(args: argparse.Namespace) -> int:
    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    remote = store.get(name)
    node = _cm.open_remote(remote, create=True)
    pin = node.l4.pin
    # 定義に書かれていない ost / path は、実際に使った値（作業ディレクトリの設定）を出す。
    cfg = json.loads((node.clayfs.clayfs_meta / _cm.cli_mod.CONFIG_FILENAME).read_text(encoding="utf-8"))
    effective_path = cfg.get("sub_path") or remote.path
    effective_ost = remote.ost or f"{cfg.get('ost_host', '')}:{cfg.get('ost_port', '')}"
    print(f"Remote      : {name}")
    print(f"Registry    : {remote.registry}")
    print(f"OST         : {effective_ost}" + ("" if remote.ost else "  (L2 のロケータから解決)"))
    print(f"Subtree     : {effective_path}" + ("" if remote.path else "  (L2 で書き手鍵から解決)"))
    print(f"Workdir     : {remote.resolved_workdir()}")
    print(f"Local Pin   : v{pin.version} (epoch={pin.delegation_epoch})")
    try:
        del_env, _loc, head_env = node.registry.resolve(effective_path)
        if del_env:
            dp = del_env["payload"]
            print(f"Active L1   : epoch={dp['epoch']} base_version={dp['base_version']}")
        if head_env:
            hp = head_env["payload"]
            print(
                f"Remote Head : v{hp['version']} (epoch={hp['delegation_epoch']}, "
                f"root={hp['root_plain_id'][:12]}...)"
            )
        else:
            print("Remote Head : (empty)")
    except Exception as e:  # noqa: BLE001 - 表示のためのコマンドなので落とさない
        print(f"Remote Head : [unreachable: {e}]")
    return 0


def cmd_fs(args: argparse.Namespace) -> int:
    """ローカルディレクトリの CoW 検出とスナップショット (リモート不要)。"""
    from dfs.fs import FileSystem, detect_backends

    root = Path(args.path).expanduser()
    if args.action == "info":
        for info in detect_backends(root):
            mark = "*" if info.available else " "
            print(f"{mark} {info.name:<10} {info.capability.value:<10} {info.detail}")
        f = FileSystem(root, backend=args.backend)
        print()
        print(f"selected    : {f.backend.name} (cow={f.is_cow})")
        return 0
    if args.action == "snapshot":
        f = FileSystem(root, backend=args.backend)
        snap_id = _cm._validate_snapshot_id(args.snap_id)
        result = f.take_snapshot(snap_id)
        print(f"snapshot    : {result.snapshot_id}")
        print(f"path        : {result.path}")
        print(f"backend     : {result.backend}")
        print(f"files       : {result.files}")
        print(f"bytes       : {result.bytes_copied}")
        for w in result.warnings:
            print(f"warning     : {w}", file=_cm.sys.stderr)
        return 0
    if args.action == "materialize":
        snap_id = _cm._validate_snapshot_id(args.snap_id) if args.snap_id else None
        if args.src:
            src = Path(args.src).expanduser()
        elif snap_id:
            src = root / ".clayfs" / "snapshots" / snap_id
        else:
            raise _cm.UsageError("materialize には --src か snap_id が必要")
        if not args.dst:
            raise _cm.UsageError("materialize には出力先が必要")
        f = FileSystem(root, backend=args.backend)
        out = f.materialize(src, Path(args.dst).expanduser())
        print(f"materialize : {out}")
        return 0
    raise _cm.UsageError(f"unknown fs action: {args.action}")


def cmd_mkdir(args: argparse.Namespace) -> int:
    """リモートにディレクトリを作る（空のディレクトリも版に残る）。"""
    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    remote = store.get(name)
    _cm._require_writable(remote)
    sub = _cm._norm_prefix(sub)
    if not sub:
        raise _cm.UsageError("mkdir にはディレクトリのパスが必要です（例: remote:dir/sub）")

    node = _cm.open_remote(remote, create=True)
    _cm.refresh_cache(node)
    existing = _cm._remote_dir_paths(node) | _cm._remote_file_paths(node)
    if sub in existing:
        print(f"[dfscli] mkdir: すでにあります: {name}:{sub}", file=_cm.sys.stderr)
        return 0

    target = _cm._tree_path(node, sub)
    target.mkdir(parents=True, exist_ok=True)
    log_env, sent = _cm._push(node, remote)
    print(f"[dfscli] mkdir OK -> v{log_env['payload']['version']} | {sub}/ | sent={sent} B")
    return 0


def cmd_rm(args: argparse.Namespace) -> int:
    """リモートのファイル（または ``--recursive`` でディレクトリ）を消す。

    rclone の ``delete`` / ``deletefile`` に当たる。消した後に空になったディレクトリは、
    ``--rmdirs`` を付けたときだけ片付ける（既定は空ディレクトリを残す。dfs は空の
    ディレクトリも版に残すため、消すか残すかを選べるようにしてある）。
    """
    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    remote = store.get(name)
    _cm._require_writable(remote)
    sub = _cm._norm_prefix(sub)
    if not sub:
        raise _cm.UsageError("rm にはパスが必要です（例: remote:dir/file.txt）")

    node = _cm.open_remote(remote, create=True)
    _cm.refresh_cache(node)

    files = _cm._remote_file_paths(node)
    dirs = _cm._remote_dir_paths(node)
    is_dir = sub in dirs
    targets: List[str] = []
    if sub in files:
        targets = [sub]
    elif is_dir:
        if not args.recursive:
            raise _cm.UsageError(
                f"{name}:{sub} はディレクトリです。中身ごと消すなら --recursive を付けてください"
            )
        targets = sorted(p for p in files if p == sub or p.startswith(sub + "/"))
        if not targets and not args.rmdirs:
            # 中身が無いディレクトリ。消すには --rmdirs が要る
            raise _cm.UsageError(
                f"{name}:{sub} は空のディレクトリです。消すなら --rmdirs を付けてください"
            )
    else:
        raise _cm.UsageError(f"{name}:{sub} は見つかりません")

    if not targets:
        if not args.rmdirs:
            print(f"[dfscli] rm: 消すファイルがありません（{name}:{sub}）", file=_cm.sys.stderr)
            return 0
        # --rmdirs なら、ファイルが無くても空ディレクトリの掃除に進む
        print(
            f"[dfscli] rm: {name}:{sub} にファイルはありません。空ディレクトリを片付けます",
            file=_cm.sys.stderr,
        )

    _print_plan("rm", [f"delete {name}:{p}" for p in targets], args.dry_run)
    if args.dry_run:
        return 0

    _cm._remove_from_tree(node, targets)
    removed_dirs: List[str] = []
    if args.rmdirs:
        if is_dir:
            _cm._remove_from_tree(node, [sub])
        removed_dirs.extend(_cm.prune_empty_parents(node, [sub]))

    log_env, sent = _cm._push(node, remote)
    extra = f" | 空になったディレクトリ {len(removed_dirs)} 件も削除" if removed_dirs else ""
    print(
        f"[dfscli] rm OK -> v{log_env['payload']['version']} "
        f"| 削除 {len(targets)} 件{extra} | sent={sent} B"
    )
    return 0


def cmd_rmdir(args: argparse.Namespace) -> int:
    """空のディレクトリを消す（中身があれば断る）。"""
    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    remote = store.get(name)
    _cm._require_writable(remote)
    sub = _cm._norm_prefix(sub)
    if not sub:
        raise _cm.UsageError("rmdir にはディレクトリのパスが必要です（例: remote:dir/sub）")

    node = _cm.open_remote(remote, create=True)
    _cm.refresh_cache(node)

    dirs = _cm._remote_dir_paths(node)
    files = _cm._remote_file_paths(node)
    if sub not in dirs:
        raise _cm.UsageError(f"{name}:{sub} はディレクトリではありません")
    children = [p for p in files if p.startswith(sub + "/")] + [
        d for d in dirs if d.startswith(sub + "/")
    ]
    if children:
        raise _cm.UsageError(
            f"{name}:{sub} は空ではありません（{len(children)} 件が下にあります）"
        )

    _print_plan("rmdir", [f"delete {name}:{sub}/"], args.dry_run)
    if args.dry_run:
        return 0

    _cm._remove_from_tree(node, [sub])
    _cm.prune_empty_parents(node, [sub])
    log_env, sent = _cm._push(node, remote)
    print(f"[dfscli] rmdir OK -> v{log_env['payload']['version']} | {sub}/ | sent={sent} B")
    return 0


def cmd_purge(args: argparse.Namespace) -> int:
    """指定パスの中身をすべて消す（ディレクトリ自身も消す）。"""
    store = _cm.RemoteStore()
    raw_remote = args.remote
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    remote = store.get(name)
    _cm._require_writable(remote)
    sub = _cm._norm_prefix(sub)

    node = _cm.open_remote(remote, create=True)
    _cm.refresh_cache(node)

    files = _cm._remote_file_paths(node)
    dirs = _cm._remote_dir_paths(node)
    if sub:
        targets = sorted(p for p in files if p == sub or p.startswith(sub + "/"))
        target_dirs = sorted((d for d in dirs if d == sub or d.startswith(sub + "/")),
                             key=lambda d: len(d.split("/")), reverse=True)
    else:
        targets = sorted(files)
        target_dirs = sorted(dirs, key=lambda d: len(d.split("/")), reverse=True)

    if not targets and not target_dirs:
        print(f"[dfscli] purge: 消すものがありません（{name}:{sub}）", file=_cm.sys.stderr)
        return 0

    _print_plan(
        "purge",
        [f"delete {name}:{p}" for p in targets] + [f"rmdir  {name}:{d}/" for d in target_dirs],
        args.dry_run,
    )
    if args.dry_run:
        return 0

    _cm._remove_from_tree(node, targets + target_dirs)
    _cm.prune_empty_dirs(node)
    log_env, sent = _cm._push(node, remote)
    print(
        f"[dfscli] purge OK -> v{log_env['payload']['version']} "
        f"| ファイル {len(targets)} 件・ディレクトリ {len(target_dirs)} 件 | sent={sent} B"
    )
    return 0


def cmd_touch(args: argparse.Namespace) -> int:
    """リモートの作業ディレクトリを初期化する（push/pull はしない）。"""
    store = _cm.RemoteStore()
    name, _sub = _cm.split_remote_spec(args.remote, args.remote_name)
    remote = store.get(name)
    node = _cm.open_remote(remote, create=True)
    print(f"[dfscli] 初期化しました: {node.clayfs.mount_root}")
    return 0


def _tree_file_map(
    node: _cm.DFSNode,
    prefix: str,
    version: Optional[int] = None,
) -> Tuple[int, Dict[str, Dict[str, Any]]]:
    """指定版（または最新）のファイル一覧を ``rel_path -> row`` で返す。"""
    if version is None:
        head = node.l4.sync_head(node.registry)
        if head is None:
            return 0, {}
    else:
        head, _del, _loc = node.l4.resolve_verified(node.registry, version=int(version))
        if head is None:
            raise _cm.UsageError(f"指定の版が見つかりません: v{version}")
    node.refresh_read_ost()
    p = head["payload"]
    root_store = getattr(node, "root_store", None) or getattr(node.read_builder, "root_store", None)
    with node.read_ost.session():
        rows = node.read_builder.list_tree(
            p["root_plain_id"], p["root_wire_id"], root_store=root_store
        )
    files: Dict[str, Dict[str, Any]] = {}
    pfx = f"{prefix}/" if prefix else ""
    for row in rows:
        if row.get("type") != "file":
            continue
        rpath = str(row.get("path") or "")
        if pfx:
            if not rpath.startswith(pfx):
                continue
            rel = rpath[len(pfx) :]
        else:
            rel = rpath
        if rel:
            files[rel] = row
    return int(p["version"]), files


def _local_plain_ids(node: _cm.DFSNode, path: Path) -> List[str]:
    """ローカルファイルをデフォルトチャンク単位で分割した ``plain_id`` 列を返す。"""
    ids: List[str] = []
    with path.open("rb") as f:
        for raw in node.builder._iter_source_chunks(f):
            ids.append(node.crypto.compute_plain_id(raw).hex())
    return ids


def cmd_diff(args: argparse.Namespace) -> int:
    """ローカルとリモート、または任意の 2 版間のファイル差分を表示する。"""
    import json as _json

    store = _cm.RemoteStore()
    v1_arg = getattr(args, "v1", None)
    v2_arg = getattr(args, "v2", None)
    as_json = bool(getattr(args, "json", False))

    if v1_arg is not None:
        raw_remote = args.source
        if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
            raw_remote = f"{raw_remote}:"
        name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
        remote = store.get(name)
        prefix = _cm._norm_prefix(sub)
        node = _cm.open_remote(remote, create=True)
        ver1, map1 = _tree_file_map(node, prefix, version=int(v1_arg))
        ver2, map2 = _tree_file_map(node, prefix, version=int(v2_arg) if v2_arg is not None else None)

        added: List[Dict[str, Any]] = []
        deleted: List[Dict[str, Any]] = []
        modified: List[Dict[str, Any]] = []
        for path in sorted(set(map1) | set(map2)):
            r1 = map1.get(path)
            r2 = map2.get(path)
            if r1 is None and r2 is not None:
                added.append({"path": path, "size": int(r2.get("size", 0))})
            elif r2 is None and r1 is not None:
                deleted.append({"path": path, "size": int(r1.get("size", 0))})
            elif r1 is not None and r2 is not None:
                c1 = [c.get("plain_id") for c in (r1.get("chunks") or [])]
                c2 = [c.get("plain_id") for c in (r2.get("chunks") or [])]
                if int(r1.get("size", 0)) != int(r2.get("size", 0)) or c1 != c2:
                    modified.append({
                        "path": path,
                        "old_size": int(r1.get("size", 0)),
                        "new_size": int(r2.get("size", 0)),
                    })
        if as_json:
            print(_json.dumps({"v1": ver1, "v2": ver2, "added": added, "modified": modified, "deleted": deleted}, ensure_ascii=False, indent=2))
            return 0
        print(f"diff v{ver1} -> v{ver2} ({remote.name}:{prefix})")
        for item in added:
            print(f"+ {item['path']} ({item['size']} B)")
        for item in modified:
            print(f"~ {item['path']} ({item['old_size']} B -> {item['new_size']} B)")
        for item in deleted:
            print(f"- {item['path']} ({item['size']} B)")
        print(f"summary: +{len(added)} ~{len(modified)} -{len(deleted)}")
        return 0

    src_dir = Path(args.source).expanduser()
    raw_target = getattr(args, "target", None) or "local:"
    if not args.remote_name and ":" not in raw_target and not raw_target.startswith("dfs://"):
        raw_target = f"{raw_target}:"
    name, sub = _cm.split_remote_spec(raw_target, args.remote_name)
    remote = store.get(name)
    prefix = _cm._norm_prefix(sub)
    node = _cm.open_remote(remote, create=True)
    path_filter = _cm._path_filter(args, src_root=src_dir)
    local_map = _cm._filter_local(_cm._collect_local(src_dir), path_filter)
    ver, remote_map = _tree_file_map(node, prefix, version=None)

    added = []
    deleted = []
    modified = []
    for path in sorted(set(local_map) | set(remote_map)):
        if not path_filter.allows(path):
            continue
        lp = local_map.get(path)
        rr = remote_map.get(path)
        if rr is None and lp is not None:
            added.append({"path": path, "size": lp.stat().st_size})
        elif lp is None and rr is not None:
            deleted.append({"path": path, "size": int(rr.get("size", 0))})
        elif lp is not None and rr is not None:
            lsize = lp.stat().st_size
            rsize = int(rr.get("size", 0))
            if lsize != rsize:
                modified.append({"path": path, "remote_size": rsize, "local_size": lsize})
            else:
                r_pids = [c.get("plain_id") for c in (rr.get("chunks") or [])]
                l_pids = _local_plain_ids(node, lp)
                if l_pids != r_pids:
                    modified.append({"path": path, "remote_size": rsize, "local_size": lsize})

    if as_json:
        print(_json.dumps({"remote_version": ver, "added": added, "modified": modified, "deleted": deleted}, ensure_ascii=False, indent=2))
        return 0
    print(f"diff {src_dir} vs {remote.name}:{prefix} (v{ver})")
    for item in added:
        print(f"+ {item['path']} ({item['size']} B)")
    for item in modified:
        print(f"~ {item['path']} ({item['remote_size']} B -> {item['local_size']} B)")
    for item in deleted:
        print(f"- {item['path']} ({item['size']} B)")
    print(f"summary: +{len(added)} ~{len(modified)} -{len(deleted)}")
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    """指定版（または最新版）から特定ファイル・ディレクトリだけをピンポイント復元する。"""
    store = _cm.RemoteStore()
    raw_remote = args.src
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    remote = store.get(name)
    prefix = _cm._norm_prefix(sub)
    node = _cm.open_remote(remote, create=True)
    version = getattr(args, "version", None)
    if version is None:
        head = node.l4.sync_head(node.registry)
        if head is None:
            raise _cm.UsageError(f"リモート {remote.name!r} に版がありません")
    else:
        head, _del, _loc = node.l4.resolve_verified(node.registry, version=int(version))
        if head is None:
            raise _cm.UsageError(f"指定の版が見つかりません: v{version}")

    node.refresh_read_ost()
    p = head["payload"]
    root_pid = p["root_plain_id"]
    root_wid = p["root_wire_id"]
    ver_num = int(p["version"])
    root_store = getattr(node, "root_store", None) or getattr(node.read_builder, "root_store", None)

    with node.read_ost.session():
        entries = node.read_builder.list_tree(root_pid, root_wid, root_store=root_store)

    file_entries = [e for e in entries if e.get("type") == "file"]
    dest = Path(args.dest).expanduser()
    exact = next((e for e in file_entries if e["path"] == prefix), None)
    if exact is not None:
        target = (dest / Path(prefix).name) if dest.is_dir() else dest
        target.parent.mkdir(parents=True, exist_ok=True)
        with node.read_ost.session():
            with target.open("wb") as out:
                for chunk in node.read_builder.iter_remote_file(root_pid, root_wid, prefix, root_store=root_store):
                    out.write(chunk)
        print(f"[dfscli] restore OK <- v{ver_num} | {prefix} -> {target}")
        return 0

    pfx = f"{prefix}/" if prefix else ""
    targets = [e["path"] for e in file_entries if not pfx or e["path"].startswith(pfx)]
    if not targets:
        raise _cm.UsageError(f"復元対象が見つかりません: {remote.name}:{prefix} (v{ver_num})")

    dest.mkdir(parents=True, exist_ok=True)
    count = 0
    with node.read_ost.session():
        for rpath in targets:
            rel = rpath[len(pfx) :] if pfx else rpath
            out_path = _cm.safe_target(dest, rel, create_parents=True)
            with out_path.open("wb") as out:
                for chunk in node.read_builder.iter_remote_file(root_pid, root_wid, rpath, root_store=root_store):
                    out.write(chunk)
            count += 1
    print(f"[dfscli] restore OK <- v{ver_num} | {count} ファイル -> {dest}")
    return 0


def cmd_find(args: argparse.Namespace) -> int:
    """手元の復号済みマニフェスト上でファイル名・サイズ・種別を検索する（サーバーに平文を見せない）。"""
    import json as _json
    from fnmatch import fnmatchcase as _fnmatch
    from dfs.lazy_mount import parse_byte_size

    store = _cm.RemoteStore()
    raw_remote = getattr(args, "remote", None) or "local:"
    if not args.remote_name and ":" not in raw_remote and not raw_remote.startswith("dfs://"):
        raw_remote = f"{raw_remote}:"
    name, sub = _cm.split_remote_spec(raw_remote, args.remote_name)
    remote = store.get(name)
    prefix = _cm._norm_prefix(sub)
    node = _cm.open_remote(remote, create=True)
    entries = node.list_remote()

    min_size = parse_byte_size(args.min_size) if getattr(args, "min_size", None) else None
    max_size = parse_byte_size(args.max_size) if getattr(args, "max_size", None) else None
    want_type = getattr(args, "type", None)
    name_pat = getattr(args, "name", None)
    ext = getattr(args, "ext", None)
    if ext:
        ext = ext if ext.startswith(".") else f".{ext}"
        ext = ext.lower()

    pfx = f"{prefix}/" if prefix else ""
    matches: List[Dict[str, Any]] = []
    for row in entries:
        rpath = str(row.get("path") or "")
        if pfx and rpath != prefix and not rpath.startswith(pfx):
            continue
        etype = row.get("type")
        if want_type == "f" and etype != "file":
            continue
        if want_type == "d" and etype != "dir":
            continue
        bname = rpath.rsplit("/", 1)[-1]
        if name_pat and not (_fnmatch(bname, name_pat) or _fnmatch(rpath, name_pat)):
            continue
        if ext and not bname.lower().endswith(ext):
            continue
        size = int(row.get("size", 0)) if etype == "file" else 0
        if min_size is not None and (etype != "file" or size < min_size):
            continue
        if max_size is not None and (etype != "file" or size > max_size):
            continue
        matches.append({"path": rpath, "type": etype, "size": size})

    if getattr(args, "json", False):
        print(_json.dumps(matches, ensure_ascii=False, indent=2))
        return 0
    for item in matches:
        if item["type"] == "dir":
            print(f"{item['path']}/")
        else:
            print(f"{item['path']}\t{item['size']} B")
    return 0

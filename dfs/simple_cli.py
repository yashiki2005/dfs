#!/usr/bin/env python3
"""
dfs/simple_cli.py
Unified, beginner-friendly CLI wrapper (``dfs`` / ``./cli``) over ``dfscli`` and ``dfssvc``.

Simplifies the common workflow into single commands:
  dfs start                  # start local server + auto-configure 'local' remote
  dfs push ./dir [remote]    # sync local directory (auto-starts 'local' if needed)
  dfs pull [remote] ./dir    # pull files back
  dfs ls [remote]            # list remote files
  dfs share [remote]         # generate 1-line bootstrap command
  dfs join <token|url>       # join from invite token or URL
  dfs web [remote]           # start browser UI
  dfs mount [remote] ./mnt   # FUSE mount
  dfs status / stop          # inspect or stop local server
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path
from typing import List, Optional, Sequence


DEFAULT_PUBLIC_HUBS = (
    "https://l2.yashiki.top",
    "https://eu.yashiki.top",
)
DEFAULT_PUBLIC_HUB = DEFAULT_PUBLIC_HUBS[0]
_NAT_HUB_MSG = "NAT を突破するために yashiki.top を利用します（--no-hub で無効化できます）"


def _resolve_hub_urls(hub: Optional[str | Sequence[str]], no_hub: bool) -> List[str]:
    if no_hub:
        return []
    if hub is not None:
        items = [hub] if isinstance(hub, str) else list(hub)
    elif "DFS_DEFAULT_HUB" in os.environ:
        raw_env = os.environ.get("DFS_DEFAULT_HUB", "").strip()
        if not raw_env:
            return []
        items = [raw_env]
    else:
        items = list(DEFAULT_PUBLIC_HUBS)
    urls: List[str] = []
    seen = set()
    for item in items:
        for part in str(item or "").split(","):
            val = part.strip()
            if val and val not in seen:
                seen.add(val)
                urls.append(val)
    return urls


def _ensure_local_ready(
    name: str = "local",
    *,
    port: Optional[int] = None,
    secret: Optional[str] = None,
    bind: str = "127.0.0.1",
    advertise: Optional[str] = None,
    hub: Optional[str] = None,
    no_hub: bool = False,
) -> None:
    """Start ``dfssvc`` if not running and register the remote in ``RemoteStore``."""
    from . import cli_main
    from . import svc as svc_mod
    from .i18n import _
    from .remotes import RemoteStore

    svc_store = svc_mod.ServiceStore()
    existing_svc = svc_store.services.get(name)
    if existing_svc is None or not existing_svc.is_running():
        start_argv = ["start", "--name", name]
        if bind and bind != "127.0.0.1":
            start_argv.extend(["--host", bind])
        if port is not None:
            start_argv.extend(["--port", str(port)])
        if advertise:
            start_argv.extend(["--advertise", advertise])
        effective_hubs = _resolve_hub_urls(hub, no_hub)
        if effective_hubs:
            print(f"[dfs] {_(_NAT_HUB_MSG)}", file=sys.stderr)
            for hub_url in effective_hubs:
                start_argv.extend(["--join", hub_url])
        rc = svc_mod.main(start_argv)
        if rc != 0:
            raise SystemExit(rc)
        svc_store = svc_mod.ServiceStore()
        existing_svc = svc_store.services.get(name)

    if existing_svc is None:
        raise SystemExit(1)

    remote_store = RemoteStore()
    if name not in remote_store.remotes:
        chosen_secret = secret or os.environ.get("DFS_SECRET") or secrets.token_urlsafe(24)
        root_key_path = Path(existing_svc.root_key).expanduser()
        root_pub = Path(f"{root_key_path}.pub")
        cfg_argv = [
            "config",
            "create",
            name,
            "--registry",
            existing_svc.registry_url,
            "--key",
            existing_svc.writer_key,
            "--secret",
            chosen_secret,
        ]
        if root_pub.is_file():
            cfg_argv.extend(["--root-pubkey", str(root_pub)])
        else:
            cfg_argv.append("--allow-tofu")
        rc = cli_main.main(cfg_argv)
        if rc != 0:
            raise SystemExit(rc)


def _normalize_remote_target(target: Optional[str], default_remote: str = "local") -> str:
    if not target:
        return f"{default_remote}:"
    if target.startswith("dfs://") or ":" in target:
        return target
    return f"{target}:"


def _cmd_start(args: argparse.Namespace) -> int:
    _ensure_local_ready(
        args.name,
        port=args.port,
        secret=args.secret,
        bind=args.bind,
        advertise=args.advertise,
        hub=args.hub,
        no_hub=args.no_hub,
    )
    return 0


def _cmd_stop(args: argparse.Namespace) -> int:
    from . import svc as svc_mod

    argv = ["stop", args.name]
    if args.forget:
        argv.append("--forget")
    return int(svc_mod.main(argv) or 0)


def _cmd_status(args: argparse.Namespace) -> int:
    from . import svc as svc_mod

    argv = ["status"]
    if args.name:
        argv.append(args.name)
    if args.watch:
        argv.append("--watch")
    if args.poll is not None:
        argv.extend(["--poll", str(args.poll)])
    return int(svc_mod.main(argv) or 0)


def _cmd_push(args: argparse.Namespace) -> int:
    from . import cli_main
    from .remotes import RemoteStore

    target = _normalize_remote_target(args.target)
    remote_name = target.split(":", 1)[0]
    if target.startswith("dfs://"):
        remote_name = target[len("dfs://") :].split("/", 1)[0].split(":", 1)[0]
    if remote_name == "local":
        from . import svc as svc_mod

        svc_rec = svc_mod.ServiceStore().services.get("local")
        if (
            "local" not in RemoteStore().remotes
            or svc_rec is None
            or not (svc_rec.is_running() or svc_mod._recorded_server_is_alive(svc_rec))
        ):
            _ensure_local_ready("local", no_hub=args.no_hub)
    argv = ["sync", args.src, target]
    if args.dry_run:
        argv.append("--dry-run")
    if args.delete:
        argv.append("--delete")
    if args.watch:
        argv.append("--watch")
    if args.poll is not None:
        argv.extend(["--poll", str(args.poll)])
    if args.debounce is not None:
        argv.extend(["--debounce", str(args.debounce)])
    if args.no_ignore:
        argv.append("--no-ignore")
    if args.chunking:
        argv.extend(["--chunking", args.chunking])
    return int(cli_main.main(argv) or 0)


def _cmd_pull(args: argparse.Namespace) -> int:
    from . import cli_main

    if args.dest is None:
        source = "local:"
        dest = args.source
    else:
        source = _normalize_remote_target(args.source)
        dest = args.dest
    return int(cli_main.main(["pull", source, dest]) or 0)


def _cmd_ls(args: argparse.Namespace) -> int:
    from . import cli_main

    return int(cli_main.main(["ls", _normalize_remote_target(args.target)]) or 0)


def _cmd_share(args: argparse.Namespace) -> int:
    from . import cli_main

    argv = ["share", args.remote]
    if args.name:
        argv.extend(["--name", args.name])
    if args.write_path:
        argv.extend(["--write-path", args.write_path])
    if args.workers:
        argv.extend(["--workers", str(args.workers)])
    if args.token_only:
        argv.append("--token-only")
    return int(cli_main.main(argv) or 0)


def _cmd_collect(args: argparse.Namespace) -> int:
    from . import cli_main

    if args.dest is None:
        remote = "local"
        dest = args.remote
    else:
        remote = args.remote
        dest = args.dest
    argv = ["collect", remote, dest]
    if args.write_path:
        argv.extend(["--write-path", args.write_path])
    if args.workers is not None:
        argv.extend(["--workers", str(args.workers)])
    if args.force:
        argv.append("--force")
    return int(cli_main.main(argv) or 0)


def _cmd_diff(args: argparse.Namespace) -> int:
    from . import cli_main

    argv = ["diff", args.source]
    if args.target:
        argv.append(_normalize_remote_target(args.target) if args.v1 is None else args.target)
    if args.v1 is not None:
        argv.extend(["--v1", str(args.v1)])
    if args.v2 is not None:
        argv.extend(["--v2", str(args.v2)])
    if args.no_ignore:
        argv.append("--no-ignore")
    if args.json:
        argv.append("--json")
    return int(cli_main.main(argv) or 0)


def _cmd_gc(args: argparse.Namespace) -> int:
    from . import cli_main

    argv = ["gc", args.remote]
    if args.keep_last is not None:
        argv.extend(["--keep-last", str(args.keep_last)])
    if args.keep_snapshots is not None:
        argv.extend(["--keep-snapshots", str(args.keep_snapshots)])
    if args.cache_size:
        argv.extend(["--cache-size", args.cache_size])
    if args.ost_dir:
        argv.extend(["--ost-dir", args.ost_dir])
    if args.dry_run:
        argv.append("--dry-run")
    return int(cli_main.main(argv) or 0)


def _cmd_revoke(args: argparse.Namespace) -> int:
    from . import cli_main

    argv = ["revoke", args.remote, "--write-path", args.write_path]
    if args.root_key:
        argv.extend(["--root-key", args.root_key])
    return int(cli_main.main(argv) or 0)


def _cmd_rotate(args: argparse.Namespace) -> int:
    from . import cli_main

    argv = ["rotate", args.remote]
    if args.new_secret:
        argv.extend(["--new-secret", args.new_secret])
    if args.rotate_key:
        argv.append("--rotate-key")
    if args.root_key:
        argv.extend(["--root-key", args.root_key])
    if args.no_repush:
        argv.append("--no-repush")
    return int(cli_main.main(argv) or 0)


def _cmd_restore(args: argparse.Namespace) -> int:
    from . import cli_main

    argv = ["restore", _normalize_remote_target(args.src), args.dest]
    if args.version is not None:
        argv.extend(["--version", str(args.version)])
    return int(cli_main.main(argv) or 0)


def _cmd_find(args: argparse.Namespace) -> int:
    from . import cli_main

    argv = ["find", _normalize_remote_target(args.remote)]
    if args.name:
        argv.extend(["--name", args.name])
    if args.type:
        argv.extend(["--type", args.type])
    if args.ext:
        argv.extend(["--ext", args.ext])
    if args.min_size:
        argv.extend(["--min-size", args.min_size])
    if args.max_size:
        argv.extend(["--max-size", args.max_size])
    if args.json:
        argv.append("--json")
    return int(cli_main.main(argv) or 0)


def _cmd_gc(args: argparse.Namespace) -> int:
    from . import cli_main

    argv = ["gc", args.remote]
    if args.keep_last is not None:
        argv.extend(["--keep-last", str(args.keep_last)])
    if args.keep_snapshots is not None:
        argv.extend(["--keep-snapshots", str(args.keep_snapshots)])
    if args.cache_size:
        argv.extend(["--cache-size", args.cache_size])
    if args.ost_dir:
        argv.extend(["--ost-dir", args.ost_dir])
    if args.dry_run:
        argv.append("--dry-run")
    return int(cli_main.main(argv) or 0)


def _cmd_revoke(args: argparse.Namespace) -> int:
    from . import cli_main

    argv = ["revoke", args.remote, "--write-path", args.write_path]
    if args.root_key:
        argv.extend(["--root-key", args.root_key])
    return int(cli_main.main(argv) or 0)


def _cmd_rotate(args: argparse.Namespace) -> int:
    from . import cli_main

    argv = ["rotate", args.remote]
    if args.new_secret:
        argv.extend(["--new-secret", args.new_secret])
    if args.rotate_key:
        argv.append("--rotate-key")
    if args.root_key:
        argv.extend(["--root-key", args.root_key])
    if args.no_repush:
        argv.append("--no-repush")
    return int(cli_main.main(argv) or 0)


def _cmd_join(args: argparse.Namespace) -> int:
    from . import cli_main

    target = args.target.strip()
    if target.startswith(("dfs-ro-v1:", "dfs-rw-v1:")):
        argv = ["invite", "join", target]
        if args.name:
            argv.extend(["--name", args.name])
        if args.dest:
            argv.extend(["--dest", args.dest])
        if args.watch:
            argv.append("--watch")
        else:
            argv.append("--sync")
        return int(cli_main.main(argv) or 0)

    argv = ["join", target]
    if args.name:
        argv.extend(["--name", args.name])
    if args.secret:
        argv.extend(["--secret", args.secret])
    if args.allow_tofu:
        argv.append("--allow-tofu")
    if args.sync:
        argv.append("--sync")
    return int(cli_main.main(argv) or 0)


def _cmd_web(args: argparse.Namespace) -> int:
    from . import cli_main

    argv = ["web", _normalize_remote_target(args.remote)]
    if args.bind:
        argv.extend(["--bind", args.bind])
    if args.port is not None:
        argv.extend(["--port", str(args.port)])
    if args.read_only:
        argv.append("--read-only")
    return int(cli_main.main(argv) or 0)


def _cmd_mount(args: argparse.Namespace) -> int:
    from . import cli_main

    if args.mountpoint is None:
        remote = "local:"
        mountpoint = args.remote
    else:
        remote = _normalize_remote_target(args.remote)
        mountpoint = args.mountpoint
    argv = ["mount", remote, mountpoint]
    if args.read_only:
        argv.append("--read-only")
    if args.lazy:
        argv.append("--lazy")
    if args.cache_size is not None:
        argv.extend(["--cache-size", str(args.cache_size)])
    if args.cache_dir:
        argv.extend(["--cache-dir", str(args.cache_dir)])
    if args.prefetch is not None:
        argv.extend(["--prefetch", str(args.prefetch)])
    if args.allow_other:
        argv.append("--allow-other")
    if args.debug:
        argv.append("--debug")
    if args.backend:
        argv.extend(["--backend", args.backend])
    return int(cli_main.main(argv) or 0)


def _cmd_list(args: argparse.Namespace) -> int:
    from . import cli_main, svc as svc_mod

    svc_mod.main(["list"])
    return int(cli_main.main(["listremotes", "--no-check"]) or 0)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dfs",
        description="dfs: simple unified CLI for encrypted sync & sharing (wraps dfscli + dfssvc)",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("start", aliases=["serve"], help="Start local server and auto-configure 'local' remote")
    p.add_argument("--name", default="local", help="Service/remote name (default: local)")
    p.add_argument("--port", type=int, help="Starting port for L2/L3")
    p.add_argument("--secret", help="Tree secret (auto-generated if omitted)")
    p.add_argument("--bind", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    p.add_argument("--advertise", help="Advertised host/IP for remote clients")
    p.add_argument(
        "--hub",
        action="append",
        default=None,
        help=f"NAT traversal hub URL (default: {', '.join(DEFAULT_PUBLIC_HUBS)})",
    )
    p.add_argument("--no-hub", action="store_true", help="Disable automatic join to yashiki.top")
    p.set_defaults(func=_cmd_start)

    p = sub.add_parser("stop", help="Stop local server")
    p.add_argument("name", nargs="?", default="local", help="Service name (default: local)")
    p.add_argument("--forget", action="store_true", help="Also remove service record")
    p.set_defaults(func=_cmd_stop)

    p = sub.add_parser("status", help="Show local server status")
    p.add_argument("name", nargs="?", default=None, help="Service name")
    p.add_argument("--watch", action="store_true", help="Continuously refresh status")
    p.add_argument("--poll", type=float, default=None, help="Polling interval in seconds for --watch")
    p.set_defaults(func=_cmd_status)

    p = sub.add_parser("push", help="Sync a local file/directory to a remote (auto-starts 'local')")
    p.add_argument("src", help="Local file or directory")
    p.add_argument("target", nargs="?", default=None, help="Remote target (default: local:)")
    p.add_argument("-n", "--dry-run", action="store_true", help="Show planned changes only")
    p.add_argument("--delete", action="store_true", help="Delete remote files missing locally")
    p.add_argument("--no-hub", action="store_true", help="Disable automatic join to yashiki.top if auto-starting")
    p.add_argument("--watch", action="store_true", help="Watch local directory and auto-push changes")
    p.add_argument("--poll", type=float, default=None, help="Polling interval in seconds for --watch")
    p.add_argument("--debounce", type=float, default=None, help="Debounce delay in seconds for --watch")
    p.add_argument("--no-ignore", action="store_true", help="Ignore .dfsignore rules")
    p.add_argument("--chunking", choices=["fixed", "cdc"], default=None, help="Chunking mode (fixed or cdc)")
    p.set_defaults(func=_cmd_push)

    p = sub.add_parser("pull", help="Pull files from a remote into a local directory")
    p.add_argument("source", help="Remote source (or local dest if using default 'local:')")
    p.add_argument("dest", nargs="?", default=None, help="Local destination directory")
    p.set_defaults(func=_cmd_pull)

    p = sub.add_parser("ls", help="List remote files")
    p.add_argument("target", nargs="?", default=None, help="Remote path (default: local:)")
    p.set_defaults(func=_cmd_ls)

    p = sub.add_parser("share", help="Generate a 1-line bootstrap command for another machine / RunPod")
    p.add_argument("remote", nargs="?", default="local", help="Remote name (default: local)")
    p.add_argument("--name", help="Remote name on the target machine")
    p.add_argument("--write-path", help="Allow scoped write-back to this subpath (e.g. out)")
    p.add_argument("--workers", type=int, default=0, help="Generate scoped write-back tokens for N parallel workers")
    p.add_argument("--token-only", action="store_true", help="Print only the invite token")
    p.set_defaults(func=_cmd_share)

    p = sub.add_parser("collect", help="Collect outputs written back by --workers N")
    p.add_argument("remote", help="Parent remote name (or dest directory if using default 'local')")
    p.add_argument("dest", nargs="?", default=None, help="Local destination directory")
    p.add_argument("--write-path", default="out", help="Base write-path prefix (default: out)")
    p.add_argument("--workers", type=int, default=None, help="Max worker index to collect")
    p.add_argument("--force", action="store_true", help="Re-download even if cached version matches")
    p.set_defaults(func=_cmd_collect)

    p = sub.add_parser("diff", help="Show differences between local dir and remote, or two versions")
    p.add_argument("source", help="Local directory (or remote:path when --v1 is used)")
    p.add_argument("target", nargs="?", default=None, help="Target remote:path (default: local:)")
    p.add_argument("--v1", type=int, default=None, help="First version number")
    p.add_argument("--v2", type=int, default=None, help="Second version number")
    p.add_argument("--no-ignore", action="store_true", help="Ignore .dfsignore rules")
    p.add_argument("--json", action="store_true", help="Output JSON")
    p.set_defaults(func=_cmd_diff)

    p = sub.add_parser("restore", help="Restore a specific file or directory from a version")
    p.add_argument("src", help="Remote path (e.g. local:model.pt)")
    p.add_argument("dest", help="Local destination path")
    p.add_argument("--version", type=int, default=None, help="Version number (default: latest)")
    p.set_defaults(func=_cmd_restore)

    p = sub.add_parser("find", help="Search decrypted remote tree client-side")
    p.add_argument("remote", nargs="?", default=None, help="Remote path (default: local:)")
    p.add_argument("--name", help="Glob pattern for filename or path")
    p.add_argument("--type", choices=["f", "d"], default=None, help="Entry type (f=file, d=dir)")
    p.add_argument("--ext", help="Filter by extension")
    p.add_argument("--min-size", help="Minimum file size (e.g. 10M)")
    p.add_argument("--max-size", help="Maximum file size (e.g. 1G)")
    p.add_argument("--json", action="store_true", help="Output JSON")
    p.set_defaults(func=_cmd_find)

    p = sub.add_parser("gc", help="Garbage-collect old snapshots, cache, and unreferenced OST chunks")
    p.add_argument("remote", nargs="?", default="local", help="Remote name (default: local)")
    p.add_argument("--keep-last", type=int, default=None, help="Number of recent versions to keep")
    p.add_argument("--keep-snapshots", type=int, default=None, help="Number of local snapshots to keep")
    p.add_argument("--cache-size", default=None, help="Max lazy cache size (e.g. 1G)")
    p.add_argument("--ost-dir", default=None, help="Local L3 OST chunk directory")
    p.add_argument("-n", "--dry-run", action="store_true", help="Show what would be freed without deleting")
    p.set_defaults(func=_cmd_gc)

    p = sub.add_parser("revoke", help="Revoke a delegated write-path / ephemeral worker key")
    p.add_argument("remote", help="Parent remote name")
    p.add_argument("--write-path", required=True, help="Subpath to revoke (e.g. out, out-worker-1)")
    p.add_argument("--root-key", help="Parent/root signing key")
    p.set_defaults(func=_cmd_revoke)

    p = sub.add_parser("rotate", help="Rotate tree_secret and optionally writer key")
    p.add_argument("remote", help="Remote name")
    p.add_argument("--new-secret", help="New tree_secret (auto-generated if omitted)")
    p.add_argument("--rotate-key", action="store_true", help="Also rotate writer Ed25519 key")
    p.add_argument("--root-key", help="Parent/root signing key for --rotate-key")
    p.add_argument("--no-repush", action="store_true", help="Skip re-encrypting and pushing current tree")
    p.set_defaults(func=_cmd_rotate)

    p = sub.add_parser("join", help="Join from an invite token or registry URL")
    p.add_argument("target", help="Invite token (dfs-ro-v1:.../dfs-rw-v1:...) or registry URL")
    p.add_argument("--name", help="Local remote name")
    p.add_argument("--dest", default="./dfs-sync", help="Destination directory for invite sync (default: ./dfs-sync)")
    p.add_argument("--secret", help="Tree secret (when joining a URL)")
    p.add_argument("--allow-tofu", action="store_true", help="Allow TOFU when root_pubkey is not pinned")
    p.add_argument("--sync", action="store_true", help="Sync once")
    p.add_argument("--watch", action="store_true", help="Keep watching and syncing")
    p.set_defaults(func=_cmd_join)

    p = sub.add_parser("web", help="Start browser file-sharing UI")
    p.add_argument("remote", nargs="?", default=None, help="Remote name (default: local:)")
    p.add_argument("--bind", help="Bind address")
    p.add_argument("--port", type=int, help="Port")
    p.add_argument("--read-only", action="store_true", help="Read-only mode")
    p.set_defaults(func=_cmd_web)

    p = sub.add_parser("mount", help="Mount remote via FUSE")
    p.add_argument("remote", help="Remote (or mountpoint if using default 'local:')")
    p.add_argument("mountpoint", nargs="?", default=None, help="Local mountpoint")
    p.add_argument("--read-only", action="store_true", help="Read-only mount")
    p.add_argument("--lazy", action="store_true", help="On-demand lazy fetch mount (with CoW overlay writes)")
    p.add_argument("--cache-size", default=None, help="Cache size limit for --lazy (e.g. 512M, 2G, 0=unlimited)")
    p.add_argument("--cache-dir", default=None, help="Cache directory for --lazy")
    p.add_argument("--prefetch", type=int, default=None, help="Prefetch chunks for --lazy (0 disables)")
    p.add_argument("--allow-other", action="store_true", help="Pass allow_other to FUSE")
    p.add_argument("--debug", action="store_true", help="Enable mount debug logging")
    p.add_argument(
        "--backend",
        choices=["auto", "fskit", "fuse-t", "macfuse", "dokan"],
        default=None,
        help="Mount backend (auto, fskit, fuse-t, macfuse, dokan)",
    )
    p.set_defaults(func=_cmd_mount)

    p = sub.add_parser("list", help="List local services and remotes")
    p.set_defaults(func=_cmd_list)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    from .i18n import configure_stdio, set_current_language

    configure_stdio()
    set_current_language(None)
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())

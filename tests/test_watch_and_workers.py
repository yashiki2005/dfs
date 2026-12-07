from __future__ import annotations

import os
import subprocess
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List

import pytest

from dfs import cli as cli_mod
from dfs import cli_main, simple_cli
from dfs.commands.transfer import _local_watch_signature
from dfs.invite import decode_invite
from dfs.l1_delegation import create_delegation_envelope
from dfs.l3_store import ChunkStoreServer
from dfs.l5_fs import DFSNode
from dfs.remotes import Remote, RemoteStore


def _keypair(base: Path, name: str) -> tuple[Path, str]:
    priv = base / name
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", f"{name}@test", "-f", str(priv)],
        check=True,
        capture_output=True,
    )
    return priv, Path(f"{priv}.pub").read_text(encoding="utf-8").strip()


def _tls_cert(base: Path) -> tuple[Path, Path]:
    cert, key = base / "cert.pem", base / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-nodes", "-subj", "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def test_local_watch_signature_detects_changes(tmp_path: Path):
    from dfs.cli_core import PathFilter

    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_text("hello", encoding="utf-8")
    pf = PathFilter()
    sig1 = _local_watch_signature(src, pf)
    time.sleep(0.02)
    (src / "a.txt").write_text("hello world", encoding="utf-8")
    sig2 = _local_watch_signature(src, pf)
    assert sig1 != sig2

    (src / "b.txt").write_text("new", encoding="utf-8")
    sig3 = _local_watch_signature(src, pf)
    assert sig2 != sig3


def test_sync_watch_detects_change_and_pushes(monkeypatch, tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "ckpt.bin").write_bytes(b"v1")

    sync_calls: List[bytes] = []

    def fake_sync_once(node, remote, prefix, src_dir, path_filter, *, checksum, delete, dry_run):
        sync_calls.append((src_dir / "ckpt.bin").read_bytes())
        return True

    from dfs.commands import transfer as transfer_mod

    monkeypatch.setattr(transfer_mod, "_sync_once", fake_sync_once)
    monkeypatch.setattr(transfer_mod._cm, "open_remote", lambda r, create=True: object())
    monkeypatch.setattr(transfer_mod._cm.RemoteStore, "get", lambda self, n: Remote(name=n, registry="http://127.0.0.1:1", key="k", secret="s", path="/d/t"))

    sleep_count = 0

    def fake_sleep(secs: float) -> None:
        nonlocal sleep_count
        sleep_count += 1
        if sleep_count == 1:
            (src / "ckpt.bin").write_bytes(b"v2-checkpoint")
        elif sleep_count >= 4:
            raise KeyboardInterrupt

    monkeypatch.setattr(transfer_mod.time, "sleep", fake_sleep)

    parser = cli_main.build_parser()
    args = parser.parse_args(["sync", str(src), "local:", "--watch", "--poll", "0.2", "--debounce", "0.1"])
    rc = transfer_mod.cmd_sync(args)
    assert rc == 0
    assert sync_calls == [b"v1", b"v2-checkpoint"]


def test_share_workers_and_collect_roundtrip(monkeypatch, tmp_path: Path, capsys):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")

    root_priv, root_pub = _keypair(tmp_path, "root")
    writer_priv, writer_pub = _keypair(tmp_path, "writer")
    cert, key = _tls_cert(tmp_path)

    ost = ChunkStoreServer(cert, key)
    pstate = cli_mod.PersistentRegistryState(tmp_path / "reg_state", "/w.local", root_pub)
    pstate.ost_endpoint = f"tls://127.0.0.1:{ost.port}"
    handler = cli_mod.make_registry_http_handler(pstate, ost)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    t_http = threading.Thread(target=httpd.serve_forever, daemon=True)
    t_http.start()

    cfg_path = tmp_path / "remotes.json"
    monkeypatch.setenv("DFS_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("DFS_CONFIG", str(cfg_path))

    try:
        reg_url = f"http://127.0.0.1:{httpd.server_address[1]}"
        now = int(time.time())
        deleg = create_delegation_envelope(
            root_priv, "/w.local", "/w.local/ds", writer_pub, 1, 0, now - 10, now + 7 * 86400
        )
        pstate.service.register_delegation(deleg, now=now)

        store = RemoteStore(cfg_path)
        store.set(
            Remote(
                name="parent",
                registry=reg_url,
                key=str(writer_priv),
                ost=f"tls://127.0.0.1:{ost.port}",
                path="/w.local/ds",
                secret="worker-secret",
                root_pubkey=root_pub,
            )
        )

        # Generate 2 worker tokens
        rc = cli_main.main(
            ["share", "parent", "--workers", "2", "--write-path", "out", "--token-only"]
        )
        assert rc == 0
        out = capsys.readouterr().out
        tokens = [line.strip() for line in out.splitlines() if line.strip().startswith("dfs-rw-v1:")]
        assert len(tokens) == 2

        info1 = decode_invite(tokens[0])
        info2 = decode_invite(tokens[1])
        assert info1["write"]["path"] == "/w.local/ds/out-worker-1"
        assert info2["write"]["path"] == "/w.local/ds/out-worker-2"

        # Simulate each worker joining and pushing its output
        for idx, tok in enumerate(tokens, start=1):
            w_cfg = tmp_path / f"worker_{idx}_remotes.json"
            monkeypatch.setenv("DFS_CONFIG", str(w_cfg))
            assert cli_main.main(["invite", "join", tok, "--name", f"ro{idx}"]) == 0

            w_store = RemoteStore(w_cfg)
            w_out_remote = w_store.get(f"parent-out-worker-{idx}")
            w_node = DFSNode(
                f"worker-{idx}",
                w_out_remote.path,
                tmp_path / f"w{idx}_mount",
                w_out_remote.key,
                Path(f"{w_out_remote.key}.pub").read_text(encoding="utf-8").strip(),
                w_out_remote.secret,
                cli_mod.RemoteRegistryClient(w_out_remote.registry_urls()),
                "127.0.0.1",
                ost.port,
                root_pubkey=root_pub,
            )
            (w_node.clayfs.work_tree / f"result_{idx}.txt").write_text(
                f"worker-{idx}-done\n", encoding="utf-8"
            )
            w_node.push(delegation_epoch=1, now=int(time.time()))

        # Parent collects all worker outputs
        monkeypatch.setenv("DFS_CONFIG", str(cfg_path))
        collect_dest = tmp_path / "collected"
        assert cli_main.main(["collect", "parent", str(collect_dest), "--write-path", "out"]) == 0
        assert (collect_dest / "worker-1" / "result_1.txt").read_text(encoding="utf-8") == "worker-1-done\n"
        assert (collect_dest / "worker-2" / "result_2.txt").read_text(encoding="utf-8") == "worker-2-done\n"
    finally:
        httpd.shutdown()
        httpd.server_close()
        ost.close()


def test_simple_cli_forwards_watch_workers_and_collect(monkeypatch, tmp_path: Path):
    captured: List[List[str]] = []

    def fake_cli_main(argv: List[str]) -> int:
        captured.append(list(argv))
        return 0

    monkeypatch.setattr(cli_main, "main", fake_cli_main)

    assert simple_cli.main([
        "push", str(tmp_path), "myremote:", "--watch", "--poll", "3", "--debounce", "0.5"
    ]) == 0
    assert captured[-1] == [
        "sync", str(tmp_path), "myremote:", "--watch", "--poll", "3.0", "--debounce", "0.5"
    ]

    assert simple_cli.main([
        "share", "myremote", "--workers", "4", "--write-path", "runs", "--token-only"
    ]) == 0
    assert captured[-1] == [
        "share", "myremote", "--write-path", "runs", "--workers", "4", "--token-only"
    ]

    assert simple_cli.main([
        "collect", "myremote", str(tmp_path / "out"), "--write-path", "runs", "--workers", "4", "--force"
    ]) == 0
    assert captured[-1] == [
        "collect", "myremote", str(tmp_path / "out"), "--write-path", "runs", "--workers", "4", "--force"
    ]

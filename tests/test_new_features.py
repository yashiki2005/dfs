from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import List

import pytest

from dfs import cli as cli_mod
from dfs import cli_main, simple_cli
from dfs.cdc import iter_cdc_chunks
from dfs.cli_core import PathFilter, load_dfsignore
from dfs.crypto import ContentAddressedCrypto
from dfs.l1_delegation import create_delegation_envelope
from dfs.l2_registry import DirectoryRegistryService
from dfs.l3_store import ChunkStoreServer
from dfs.l4_log import L4LogClient, MerkleTreeBuilder
from dfs.l5_fs import DFSNode
from dfs.remotes import Remote, RemoteStore
from dfs.web import DFSWebBackend, WebConfig, make_web_handler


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


def test_fastcdc_resync_and_roundtrip(tmp_path: Path):
    # Deterministic pseudo-random 2 MiB payload
    rng_blocks = [hashlib.sha256(f"blk-{i}".encode()).digest() for i in range(65536)]
    data = b"".join(rng_blocks)  # 2 MiB

    c1 = list(iter_cdc_chunks(io.BytesIO(data), min_size=64 * 1024, avg_size=256 * 1024, max_size=512 * 1024))
    assert b"".join(c1) == data
    assert len(c1) >= 4

    # Insert 128 bytes at the very beginning -> later CDC chunks should re-sync!
    inserted = b"X" * 128 + data
    c2 = list(iter_cdc_chunks(io.BytesIO(inserted), min_size=64 * 1024, avg_size=256 * 1024, max_size=512 * 1024))
    assert b"".join(c2) == inserted

    h1 = {hashlib.sha256(x).hexdigest() for x in c1}
    h2 = {hashlib.sha256(x).hexdigest() for x in c2}
    assert len(h1 & h2) >= 2

    # Roundtrip through MerkleTreeBuilder(chunking="cdc")
    root_priv, root_pub = _keypair(tmp_path, "root")
    writer_priv, writer_pub = _keypair(tmp_path, "writer")
    cert, key = _tls_cert(tmp_path)
    ost = ChunkStoreServer(cert, key)
    try:
        reg = DirectoryRegistryService("/cdc.local", root_pub)
        now = int(time.time())
        reg.register_delegation(
            create_delegation_envelope(root_priv, "/cdc.local", "/cdc.local/ds", writer_pub, 1, 0, now - 10, now + 3600),
            now=now,
        )
        node = DFSNode(
            "w", "/cdc.local/ds", tmp_path / "m",
            writer_priv, writer_pub, "cdc-sec", reg, "127.0.0.1", ost.port, root_pubkey=root_pub,
        )
        node.builder.chunking = "cdc"
        (node.clayfs.work_tree / "blob.bin").write_bytes(data)
        node.push(delegation_epoch=1, now=now)

        node2 = DFSNode(
            "r", "/cdc.local/ds", tmp_path / "m2",
            writer_priv, writer_pub, "cdc-sec", reg, "127.0.0.1", ost.port, root_pubkey=root_pub,
        )
        node2.pull()
        assert (node2.clayfs.work_tree / "blob.bin").read_bytes() == data
    finally:
        ost.close()


def test_dfsignore_loading_and_matching(tmp_path: Path):
    (tmp_path / ".dfsignore").write_text(
        "# comment\n\n*.tmp\nwandb/\n__pycache__\n", encoding="utf-8"
    )
    patterns = load_dfsignore(tmp_path)
    assert patterns == ["*.tmp", "wandb/", "__pycache__"]

    pf = PathFilter(excludes=patterns)
    assert pf.allows("src/train.py")
    assert not pf.allows("logs/run.tmp")
    assert not pf.allows("wandb/latest-run/debug.log")
    assert not pf.allows("pkg/__pycache__/mod.pyc")


def test_diff_restore_find_gc_revoke_rotate_e2e(monkeypatch, tmp_path: Path, capsys):
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")

    root_priv, root_pub = _keypair(tmp_path, "root")
    writer_priv, writer_pub = _keypair(tmp_path, "writer")
    cert, key = _tls_cert(tmp_path)
    ost_dir = tmp_path / "ost_chunks"
    ost_dir.mkdir()

    ost = ChunkStoreServer(cert, key, chunks_dir=ost_dir)
    pstate = cli_mod.PersistentRegistryState(tmp_path / "reg_state", "/f.local", root_pub)
    pstate.ost_endpoint = f"tls://127.0.0.1:{ost.port}"
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), cli_mod.make_registry_http_handler(pstate, ost))
    t_http = threading.Thread(target=httpd.serve_forever, daemon=True)
    t_http.start()

    cfg_path = tmp_path / "remotes.json"
    monkeypatch.setenv("DFS_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("DFS_CONFIG", str(cfg_path))

    try:
        reg_url = f"http://127.0.0.1:{httpd.server_address[1]}"
        now = int(time.time())
        pstate.service.register_delegation(
            create_delegation_envelope(root_priv, "/f.local", "/f.local/ds", writer_pub, 1, 0, now - 10, now + 7 * 86400),
            now=now,
        )
        store = RemoteStore(cfg_path)
        store.set(
            Remote(
                name="r",
                registry=reg_url,
                key=str(writer_priv),
                ost=f"tls://127.0.0.1:{ost.port}",
                path="/f.local/ds",
                secret="sec-v1",
                root_pubkey=root_pub,
            )
        )

        # Push v1
        src = tmp_path / "src"
        (src / "sub").mkdir(parents=True)
        (src / "a.txt").write_text("v1-a", encoding="utf-8")
        (src / "sub" / "old.bin").write_bytes(b"OLD-DATA-123")
        assert cli_main.main(["sync", str(src), "r:"]) == 0

        # Push v2
        (src / "a.txt").write_text("v2-a-updated", encoding="utf-8")
        (src / "sub" / "old.bin").unlink()
        (src / "model.pt").write_bytes(b"MODEL" * 100)
        assert cli_main.main(["sync", str(src), "r:", "--delete"]) == 0
        capsys.readouterr()

        # 1. diff --v1 1 --v2 2 --json
        assert cli_main.main(["diff", "r:", "--v1", "1", "--v2", "2", "--json"]) == 0
        diff_v = json.loads(capsys.readouterr().out)
        assert [x["path"] for x in diff_v["added"]] == ["model.pt"]
        assert [x["path"] for x in diff_v["modified"]] == ["a.txt"]
        assert [x["path"] for x in diff_v["deleted"]] == ["sub/old.bin"]

        # diff local vs remote
        (src / "local_only.txt").write_text("hi", encoding="utf-8")
        assert cli_main.main(["diff", str(src), "r:", "--json"]) == 0
        diff_l = json.loads(capsys.readouterr().out)
        assert [x["path"] for x in diff_l["added"]] == ["local_only.txt"]
        (src / "local_only.txt").unlink()

        # 2. restore sub/old.bin from v1
        restored = tmp_path / "restored_old.bin"
        assert cli_main.main(["restore", "r:sub/old.bin", str(restored), "--version", "1"]) == 0
        assert restored.read_bytes() == b"OLD-DATA-123"

        # 3. find --ext .pt
        capsys.readouterr()
        assert cli_main.main(["find", "r:", "--ext", ".pt", "--json"]) == 0
        found = json.loads(capsys.readouterr().out)
        assert [x["path"] for x in found] == ["model.pt"]

        # 4. gc --keep-last 1 (frees v1's unreferenced chunks!)
        before_cnt = len(list(ost_dir.glob("*.blk")))
        assert cli_main.main(["gc", "r", "--keep-last", "1", "--ost-dir", str(ost_dir)]) == 0
        after_cnt = len(list(ost_dir.glob("*.blk")))
        assert after_cnt < before_cnt

        # 5. revoke out subpath
        assert cli_main.main(["revoke", "r", "--write-path", "out"]) == 0
        paths_rows = cli_mod.RemoteRegistryClient([reg_url]).list_paths()["paths"]
        out_row = next(row for row in paths_rows if row["path"] == "/f.local/ds/out")
        assert int(out_row["epoch"]) == 1

        # 6. rotate tree_secret
        assert cli_main.main(["rotate", "r", "--new-secret", "sec-v2"]) == 0
        assert RemoteStore(cfg_path).get("r").secret == "sec-v2"
        # Verify new secret can restore model.pt from latest v3
        restored_m = tmp_path / "restored_model.pt"
        assert cli_main.main(["restore", "r:model.pt", str(restored_m)]) == 0
        assert restored_m.read_bytes() == b"MODEL" * 100
    finally:
        httpd.shutdown()
        httpd.server_close()
        ost.close()


def test_status_watch_and_web_metrics(monkeypatch, tmp_path: Path):
    from dfs import svc as svc_mod

    calls = 0

    def fake_once(args):
        nonlocal calls
        calls += 1
        return 0

    monkeypatch.setattr(svc_mod, "_print_status_once", fake_once)
    sleep_n = 0

    def fake_sleep(sec):
        nonlocal sleep_n
        sleep_n += 1
        if sleep_n >= 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(svc_mod.time, "sleep", fake_sleep)
    parser = svc_mod.build_parser()
    args = parser.parse_args(["status", "--watch", "--poll", "0.5"])
    assert svc_mod.cmd_status(args) == 0
    assert calls == 2

    # Web /api/info includes status metrics
    work = tmp_path / "work"
    work.mkdir()
    backend = DFSWebBackend(
        work_tree=work,
        remote_name="r",
        read_only=True,
        sync_fn=lambda f: 3,
        push_fn=lambda: 3,
        status_fn=lambda: {"version": 3, "total_files": 5, "dedup_ratio_pct": 42.5, "transport": "direct-tls"},
    )
    cfg = WebConfig(remote_name="r", token="tok123", read_only=True, ttl_seconds=60)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_web_handler(backend, cfg))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        import urllib.request

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            f"http://127.0.0.1:{srv.server_address[1]}/api/info",
            headers={"Authorization": "Bearer tok123"},
        )
        with opener.open(req, timeout=5) as resp:
            info = json.loads(resp.read().decode("utf-8"))
        assert info["status"]["version"] == 3
        assert info["status"]["dedup_ratio_pct"] == 42.5
        assert info["status"]["transport"] == "direct-tls"
    finally:
        srv.shutdown()
        srv.server_close()


def test_simple_cli_forwards_new_commands(monkeypatch, tmp_path: Path):
    captured: List[List[str]] = []
    monkeypatch.setattr(cli_main, "main", lambda argv: (captured.append(list(argv)), 0)[1])

    assert simple_cli.main(["diff", str(tmp_path), "r:", "--no-ignore", "--json"]) == 0
    assert captured[-1] == ["diff", str(tmp_path), "r:", "--no-ignore", "--json"]

    assert simple_cli.main(["restore", "r:a.txt", str(tmp_path / "a.txt"), "--version", "2"]) == 0
    assert captured[-1] == ["restore", "r:a.txt", str(tmp_path / "a.txt"), "--version", "2"]

    assert simple_cli.main(["find", "r:", "--name", "*.pt", "--type", "f", "--json"]) == 0
    assert captured[-1] == ["find", "r:", "--name", "*.pt", "--type", "f", "--json"]

    assert simple_cli.main(["gc", "r", "--keep-last", "3", "--dry-run"]) == 0
    assert captured[-1] == ["gc", "r", "--keep-last", "3", "--dry-run"]

    assert simple_cli.main(["revoke", "r", "--write-path", "out"]) == 0
    assert captured[-1] == ["revoke", "r", "--write-path", "out"]

    assert simple_cli.main(["rotate", "r", "--new-secret", "s2", "--no-repush"]) == 0
    assert captured[-1] == ["rotate", "r", "--new-secret", "s2", "--no-repush"]

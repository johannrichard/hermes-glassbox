from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform != "darwin" or not Path("/usr/bin/sandbox-exec").exists(),
    reason="Glassbox requires macOS Seatbelt",
)

agent = pytest.importorskip("agent.terminal_env_provider")
from glassbox.provider import GlassboxEnvironment  # noqa: E402


def _environment(tmp_path, **settings):
    workspace = tmp_path / "project"
    workspace.mkdir()
    data = tmp_path / "data"
    data.mkdir()
    return GlassboxEnvironment(
        workspace=workspace,
        timeout=20,
        task_id="test-session",
        settings={"audit": True, **settings},
        data_dir=data,
    )


def test_workspace_write_and_read(tmp_path):
    env = _environment(tmp_path)
    try:
        result = env.execute("printf hello > hello.txt")
        assert result["returncode"] == 0, result
        assert (env.workspace / "hello.txt").read_text() == "hello"
        result = env.execute("cat hello.txt")
        assert result["returncode"] == 0
        assert "hello" in result["output"]
    finally:
        env.cleanup()


def test_home_is_denied_and_audited(tmp_path):
    env = _environment(tmp_path)
    canary = Path.home() / ".glassbox-test-canary"
    canary.write_text("do-not-read", encoding="utf-8")
    try:
        result = env.execute(f"cat {canary}")
        assert result["returncode"] != 0
        assert "do-not-read" not in result["output"]
        entries = env.audit.read()
        assert any(str(canary) in entry.get("denied_paths", []) for entry in entries)
    finally:
        canary.unlink(missing_ok=True)
        env.cleanup()


def test_home_workspace_falls_back_to_an_empty_sandbox(tmp_path):
    data = tmp_path / "data"
    env = GlassboxEnvironment(
        workspace=Path.home(),
        timeout=20,
        task_id="test-home-fallback",
        settings={"audit": True},
        data_dir=data,
    )
    try:
        assert env.workspace_fallback is True
        assert env.workspace != Path(os.path.realpath(Path.home()))
        result = env.execute("pwd")
        assert result["returncode"] == 0, result
        assert result["output"].strip() == str(env.workspace)
    finally:
        env.cleanup()


def test_network_denied(tmp_path):
    if not shutil.which("curl"):
        pytest.skip("curl not installed")
    env = _environment(tmp_path)
    try:
        result = env.execute("curl -sS --max-time 2 https://example.com -o /dev/null")
        assert result["returncode"] != 0
    finally:
        env.cleanup()


def test_secret_environment_is_filtered(tmp_path):
    os.environ["GLASSBOX_TEST_SECRET"] = "must-not-leak"
    try:
        env = _environment(tmp_path)
        try:
            result = env.execute('if [ -z "${GLASSBOX_TEST_SECRET:-}" ]; then echo absent; else echo leaked; fi')
            assert "leaked" not in result["output"]
        finally:
            env.cleanup()
    finally:
        os.environ.pop("GLASSBOX_TEST_SECRET", None)


def test_session_grant_ro_and_rw_and_mid_session_refresh(tmp_path):
    import uuid
    from glassbox.grants import GrantStore

    env = _environment(tmp_path)
    shared = Path.home() / f".glassbox-test-grant-{uuid.uuid4().hex[:8]}"
    shared.mkdir()
    doc = shared / "doc.txt"
    doc.write_text("secret-data", encoding="utf-8")
    store = GrantStore(env.data_dir)
    try:
        # Initially denied.
        denied = env.execute(f"cat {doc}")
        assert denied["returncode"] != 0

        # Add ro grant mid-session: readable, not writable.
        store.add(env.task_id, str(shared), denied_paths=env.policy.denied, mode="ro")
        read_ok = env.execute(f"cat {doc}")
        assert read_ok["returncode"] == 0 and "secret-data" in read_ok["output"]
        write_no = env.execute(f"printf x > {shared / 'nope.txt'}")
        assert write_no["returncode"] != 0

        # Upgrade to rw grant: writable.
        store.add(env.task_id, str(shared), denied_paths=env.policy.denied, mode="rw")
        write_ok = env.execute(f"printf ok > {shared / 'ok.txt'}")
        assert write_ok["returncode"] == 0

        # Revoke mid-session: denied again.
        store.remove(env.task_id, str(shared))
        revoked = env.execute(f"cat {doc}")
        assert revoked["returncode"] != 0
    finally:
        env.cleanup()
        shutil.rmtree(shared, ignore_errors=True)
        assert store.list(env.task_id) == ()


def test_auto_grant_from_hook_allows_read_only_for_target_session(tmp_path):
    import uuid
    from glassbox.grants import apply_auto_grants

    env_a = _environment(tmp_path)
    env_b = GlassboxEnvironment(
        workspace=env_a.workspace,
        timeout=20,
        task_id="other-session",
        settings={"audit": True},
        data_dir=env_a.data_dir,
    )
    shared = Path.home() / f".glassbox-test-hook-{uuid.uuid4().hex[:8]}"
    shared.mkdir()
    doc = shared / "note.txt"
    doc.write_text("from-hook", encoding="utf-8")
    try:
        apply_auto_grants(
            data_dir=env_a.data_dir,
            session_id=env_a.task_id,
            user_message=f"Please read @folder:`{shared}`",
            enabled=True,
            denied_paths=env_a.policy.denied,
        )
        assert env_a.execute(f"cat {doc}")["returncode"] == 0
        assert "from-hook" in env_a.execute(f"cat {doc}")["output"]
        assert env_a.execute(f"printf nope > {shared / 'x.txt'}")["returncode"] != 0
        assert env_b.execute(f"cat {doc}")["returncode"] != 0
    finally:
        env_a.cleanup()
        env_b.cleanup()
        shutil.rmtree(shared, ignore_errors=True)


def test_grant_added_under_bare_session_id_applies_to_gateway_task_id(tmp_path):
    import uuid
    from glassbox.grants import GrantStore

    bare = f"local-{uuid.uuid4().hex}"
    full = f"session:agent:main:local:dm:{bare}"
    workspace = tmp_path / "project"
    workspace.mkdir()
    data = tmp_path / "data"
    data.mkdir()
    env = GlassboxEnvironment(
        workspace=workspace,
        timeout=20,
        task_id=full,
        settings={"audit": True},
        data_dir=data,
    )
    shared = Path.home() / f".glassbox-test-key-{uuid.uuid4().hex[:8]}"
    shared.mkdir()
    doc = shared / "hello.txt"
    doc.write_text("matched", encoding="utf-8")
    try:
        GrantStore(data).add(bare, str(shared), denied_paths=env.policy.denied, mode="ro")
        result = env.execute(f"cat {doc}")
        assert result["returncode"] == 0 and "matched" in result["output"]
    finally:
        env.cleanup()
        shutil.rmtree(shared, ignore_errors=True)
        assert GrantStore(data).list(bare) == ()

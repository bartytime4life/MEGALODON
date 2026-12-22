"""The capture tool must never open a store outside its disposable HOME."""
import importlib.util
import os
from pathlib import Path
import pwd

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("capture_workspace", ROOT / "tools/capture_workspace.py")
capture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(capture)


@pytest.fixture
def home(tmp_path, monkeypatch):
    path = tmp_path / "home"
    path.mkdir(mode=0o700)
    monkeypatch.setenv("HOME", str(path))
    # The guard also refuses root, which some test environments run as.
    user = os.geteuid() or 1000
    account = pwd.struct_passwd(("user", "x", user, user, "", str(tmp_path / "real"), "/bin/sh"))
    monkeypatch.setattr(capture.os, "geteuid", lambda: user)
    monkeypatch.setattr(capture.pwd, "getpwuid", lambda _uid: account)
    return path


def test_seed_refuses_a_checkout_and_leaves_its_database_alone(home, tmp_path, monkeypatch):
    checkout = tmp_path / "checkout"
    (checkout / "data").mkdir(parents=True)
    database = checkout / "data/megalodon.db"
    database.write_bytes(b"an existing store")
    monkeypatch.chdir(checkout)
    with pytest.raises(SystemExit, match="Change into the disposable HOME"):
        capture.seed()
    assert database.read_bytes() == b"an existing store"
    assert not list(home.iterdir())


def test_seed_refuses_a_home_that_holds_anything(home, monkeypatch):
    (home / "data").mkdir()
    (home / "data/megalodon.db").write_bytes(b"an existing store")
    monkeypatch.chdir(home)
    with pytest.raises(SystemExit, match="not empty"):
        capture.seed()
    assert (home / "data/megalodon.db").read_bytes() == b"an existing store"


def test_seed_refuses_the_real_home(home, tmp_path, monkeypatch):
    real = tmp_path / "real"
    real.mkdir()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.chdir(real)
    with pytest.raises(SystemExit, match="real home"):
        capture.seed()
    assert not list(real.iterdir())

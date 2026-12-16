"""The periodic symbol sync installs only packs that match their published MD5 (#1674 FR-6)."""

import hashlib
import io
import zipfile

import pytest
import requests

from orochi.website import tasks

BASE = "https://symbols.example/packs"


def _pack(name, content):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(f"{name}/kernel.json", content)
    return buffer.getvalue()


def _md5(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


@pytest.fixture
def source(monkeypatch, tmp_path):
    """Fake online folder: ``files`` are served, ``requested`` lists the downloads, ``path`` is the symbol folder."""

    class Source:
        files = {}
        requested = []
        path = tmp_path

        def publish(self, **packs):
            self.files["MD5SUMS"] = "".join(f"{_md5(data)}  {name}.zip\n" for name, data in packs.items()).encode()
            self.files.update({f"{name}.zip": data for name, data in packs.items()})

        def sync(self):
            self.requested.clear()
            return tasks.sync_volatility_symbols.func()

    src = Source()
    src.files, src.requested = {}, []

    def get(url, **kwargs):
        name = url.removeprefix(f"{BASE}/")
        if name != "MD5SUMS":
            src.requested.append(name)
        response = requests.Response()
        response.status_code = 200 if name in src.files else 404
        response.raw = io.BytesIO(src.files.get(name, b""))
        return response

    values = {"VOLATILITY_SYMBOL_PATH": str(tmp_path), "VOLATILITY_SYMBOL_DOWNLOAD_PATH": BASE}
    monkeypatch.setattr(tasks.Setting, "get", lambda name, default=None: values.get(name, default))
    monkeypatch.setattr(tasks.requests, "get", get)
    monkeypatch.setattr("orochi.website.symbols_assistant.ensure_symbol_environment", lambda: None)
    monkeypatch.setattr("orochi.website.symbols_assistant.distribute_symbols_to_workers", lambda: None)
    monkeypatch.setattr("orochi.utils.symbol_index.clear_downloads", lambda: None)
    return src


def test_matching_packs_are_installed_once(source):
    """A pack with the published hash is installed, and not downloaded again until it changes."""
    source.publish(linux=_pack("linux", "one"))
    source.sync()
    assert (source.path / "linux/kernel.json").read_text() == "one"
    source.sync()
    assert source.requested == []
    source.publish(linux=_pack("linux", "two"))
    source.sync()
    assert (source.path / "linux/kernel.json").read_text() == "two"


@pytest.mark.parametrize("problem", ["altered", "missing"])
def test_bad_pack_keeps_the_installed_symbols_and_is_tried_again(source, problem):
    """An altered or missing pack fails the sync; the old symbols stay, the other packs are still installed."""
    source.publish(linux=_pack("linux", "old"))
    source.sync()

    good = _pack("linux", "new")
    source.publish(linux=good, mac=_pack("mac", "mac"))
    if problem == "altered":
        source.files["linux.zip"] = _pack("linux", "tampered")
    else:
        del source.files["linux.zip"]
    with pytest.raises(RuntimeError, match=r"linux\.zip"):
        source.sync()
    assert (source.path / "linux/kernel.json").read_text() == "old"
    assert (source.path / "mac/kernel.json").read_text() == "mac"

    source.files["linux.zip"] = good
    source.sync()
    assert source.requested == ["linux.zip"]
    assert (source.path / "linux/kernel.json").read_text() == "new"

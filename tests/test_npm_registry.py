from __future__ import annotations

import base64
import hashlib
import io
import json
import tarfile

import pytest

from gatekeeper_cli import npm_registry
from gatekeeper_cli.npm_registry import (
    files_from_npm_tarball,
    inspect_npm_versions,
)


class _Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def _tarball(files: dict[str, bytes | str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path, raw in files.items():
            data = raw.encode() if isinstance(raw, str) else raw
            info = tarfile.TarInfo(f"package/{path}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _integrity(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def test_tarball_parser_strips_package_prefix_and_never_extracts_to_disk():
    data = _tarball({"lib/index.js": "module.exports = 1;\n"})
    files = files_from_npm_tarball(data)
    assert files == {"lib/index.js": b"module.exports = 1;\n"}


def test_tarball_limits_headers_and_padding_not_just_file_payload(monkeypatch):
    monkeypatch.setattr(npm_registry, "MAX_ARCHIVE_BYTES", 2048, raising=False)
    data = _tarball({"lib/index.js": "small"})
    with pytest.raises(ValueError, match="archive.*limit"):
        files_from_npm_tarball(data)


def test_tarball_rejects_truncated_gzip_trailer():
    data = _tarball({"lib/index.js": "small"})
    with pytest.raises(ValueError, match="invalid npm tarball"):
        files_from_npm_tarball(data[:-8])


def test_tarball_counts_non_file_members(monkeypatch):
    monkeypatch.setattr(npm_registry, "MAX_ARCHIVE_MEMBERS", 2)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name in ("package/a", "package/b", "package/c"):
            item = tarfile.TarInfo(name)
            item.type = tarfile.DIRTYPE
            tar.addfile(item)
    with pytest.raises(ValueError, match="member count"):
        files_from_npm_tarball(buf.getvalue())


def test_tarball_parser_rejects_path_traversal():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        raw = b"oops"
        info = tarfile.TarInfo("../escape.js")
        info.size = len(raw)
        tar.addfile(info, io.BytesIO(raw))
    with pytest.raises(ValueError, match="unsafe archive path"):
        files_from_npm_tarball(buf.getvalue())


def test_inspect_npm_versions_verifies_integrity_and_detects_colors_pattern(monkeypatch):
    good = _tarball({
        "lib/index.js": "module.exports = require('./colors');\n",
    })
    bad = _tarball({
        "lib/index.js": (
            "module.exports = require('./colors');\n"
            "for (let i = 666; i < Infinity; i++) { console.log(i); }\n"
        ),
    })

    metadata = {
        "https://registry.npmjs.org/colors/1.4.0": {
            "name": "colors",
            "version": "1.4.0",
            "dist": {
                "tarball": "https://registry.npmjs.org/colors/-/colors-1.4.0.tgz",
                "integrity": _integrity(good),
            },
        },
        "https://registry.npmjs.org/colors/1.4.1": {
            "name": "colors",
            "version": "1.4.1",
            "dist": {
                "tarball": "https://registry.npmjs.org/colors/-/colors-1.4.1.tgz",
                "integrity": _integrity(bad),
            },
        },
    }
    payloads = {
        **{url: json.dumps(doc).encode() for url, doc in metadata.items()},
        "https://registry.npmjs.org/colors/-/colors-1.4.0.tgz": good,
        "https://registry.npmjs.org/colors/-/colors-1.4.1.tgz": bad,
    }

    def fake_open(url, *, timeout):
        assert timeout > 0
        return _Response(payloads[url])

    monkeypatch.setattr(npm_registry, "_open", fake_open)
    result = inspect_npm_versions("colors", "1.4.0", "1.4.1")
    rules = {e["rule"] for e in result["diff"]["risk_events"]}
    assert "content-infinite-loop" in rules
    assert result["candidate"]["package"]["verified_with"] == "sha512"


def test_integrity_failure_stops_analysis(monkeypatch):
    tarball = _tarball({"index.js": "module.exports = 1;"})
    metadata = json.dumps({
        "name": "x",
        "version": "1.0.0",
        "dist": {
            "tarball": "https://registry.npmjs.org/x/-/x-1.0.0.tgz",
            "integrity": "sha512-" + base64.b64encode(b"wrong").decode(),
        },
    }).encode()
    payloads = {
        "https://registry.npmjs.org/x/1.0.0": metadata,
        "https://registry.npmjs.org/x/-/x-1.0.0.tgz": tarball,
    }

    monkeypatch.setattr(
        npm_registry, "_open", lambda url, *, timeout: _Response(payloads[url])
    )
    with pytest.raises(ValueError, match="integrity verification failed"):
        npm_registry.fetch_npm_content_snapshot("x", "1.0.0")


def test_scoped_package_metadata_url_is_encoded(monkeypatch):
    seen: list[str] = []
    tarball = _tarball({"index.js": "module.exports = 1;"})
    doc = {
        "name": "@scope/pkg",
        "version": "1.0.0",
        "dist": {
            "tarball": "https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz",
            "integrity": _integrity(tarball),
        },
    }

    def fake_open(url, *, timeout):
        seen.append(url)
        if url.endswith("/@scope%2Fpkg/1.0.0"):
            return _Response(json.dumps(doc).encode())
        return _Response(tarball)

    monkeypatch.setattr(npm_registry, "_open", fake_open)
    npm_registry.fetch_npm_content_snapshot("@scope/pkg", "1.0.0")
    assert seen[0].endswith("/@scope%2Fpkg/1.0.0")


def test_non_https_registry_url_is_rejected(monkeypatch):
    with pytest.raises(ValueError, match="refusing non-HTTPS"):
        npm_registry.fetch_npm_version_metadata(
            "colors", "1.4.1", registry="http://registry.example"
        )


def test_open_rejects_unexpected_response_url(monkeypatch):
    class _RedirectedResponse(_Response):
        def geturl(self):
            return "http://registry.example/package.tgz"

    class FakeOpener:
        def open(self, request, timeout):
            return _RedirectedResponse(b"payload")

    monkeypatch.setattr(npm_registry.urllib.request, "build_opener", lambda *args: FakeOpener())

    with pytest.raises(ValueError, match="refusing unexpected registry response URL"):
        npm_registry._open("https://registry.example/package.tgz", timeout=10)


def test_tarball_parser_rejects_duplicate_normalized_paths():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path, raw in [
            ("package/lib/index.js", b"first"),
            ("package/lib/./index.js", b"second"),
        ]:
            info = tarfile.TarInfo(path)
            info.size = len(raw)
            tar.addfile(info, io.BytesIO(raw))

    with pytest.raises(ValueError, match="duplicate archive path"):
        files_from_npm_tarball(buf.getvalue())


def test_redirect_handler_rejects_before_following():
    with pytest.raises(ValueError, match="before following"):
        npm_registry._NoRedirect().redirect_request(
            None, None, 302, "Found", {}, "https://example.invalid/redirect"
        )


def test_cross_origin_tarball_rejected_before_fetch(monkeypatch):
    calls = []
    def fake_open(url, *, timeout):
        calls.append(url)
        return _Response(json.dumps({
            "name": "demo", "version": "1",
            "dist": {"tarball": "https://example.invalid/demo.tgz"},
        }).encode())
    monkeypatch.setattr(npm_registry, "_open", fake_open)
    with pytest.raises(ValueError, match="does not match configured registry origin"):
        npm_registry.fetch_npm_content_snapshot("demo", "1")
    assert calls == ["https://registry.npmjs.org/demo/1"]


def test_strongest_integrity_algorithm_must_match():
    data = b"synthetic"
    weak = "sha256-" + base64.b64encode(hashlib.sha256(data).digest()).decode()
    strong_wrong = _integrity(b"other")
    meta = npm_registry.NpmVersionMetadata("demo", "1", "https://registry.npmjs.org/demo", weak + " " + strong_wrong)
    with pytest.raises(ValueError, match="integrity verification failed"):
        npm_registry._verify_integrity(data, meta)


def test_lockfile_binding_checks_downloaded_bytes(monkeypatch):
    data = _tarball({"index.js": "module.exports = 1;"})
    doc = {"name": "demo", "version": "1",
           "dist": {"tarball": "https://registry.npmjs.org/demo/-/demo-1.tgz",
                    "integrity": _integrity(data)}}
    monkeypatch.setattr(npm_registry, "_open", lambda url, *, timeout:
                        _Response(json.dumps(doc).encode() if url.endswith("/1") else data))
    assert npm_registry.fetch_npm_content_snapshot("demo", "1", expected_integrity=_integrity(data))
    with pytest.raises(ValueError, match="lockfile integrity verification failed"):
        npm_registry.fetch_npm_content_snapshot("demo", "1", expected_integrity=_integrity(b"wrong"))


@pytest.mark.parametrize("raw", [
    b'{"dist":{"tarball":"https://registry.npmjs.org/demo.tgz"}}',
    b'{"name":"demo","dist":{"tarball":"https://registry.npmjs.org/demo.tgz"}}',
    b'{"name":"demo","version":"1","name":"demo","dist":{"tarball":"https://registry.npmjs.org/demo.tgz"}}',
    b'{"name":"demo","version":"1","dist":{"tarball":"https://registry.npmjs.org/demo.tgz","integrity":123}}',
    b'{"name":"demo","version":1,"dist":{"tarball":"https://registry.npmjs.org/demo.tgz"}}',
    b'{"name":"demo","version":"1","dist":{"tarball":"https://registry.npmjs.org/demo.tgz"},"extra":NaN}',
    b'\xff',
])
def test_registry_metadata_requires_unambiguous_typed_identity(monkeypatch, raw):
    monkeypatch.setattr(npm_registry, "_open", lambda url, *, timeout: _Response(raw))
    with pytest.raises(ValueError, match="metadata|identity"):
        npm_registry.fetch_npm_version_metadata("demo", "1")

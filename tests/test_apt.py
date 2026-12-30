import gzip
import hashlib
import io
import json
import re
import shutil
import subprocess
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy import metadata as md
from alloy.client.api import Client
from alloy.client.trust import TrustError
from alloy.openpgp import SigningKey, certificate_fingerprint
from alloy.server import auth
from alloy.server.apt import DebInfo, classify, deb_control, parse_deb822
from alloy.server.app import create_app
from alloy.server.service import AlloyError

from conftest import TestTransport, upload

HAVE_GPGV = shutil.which("gpgv") is not None
HAVE_DPKG = shutil.which("dpkg-deb") is not None


def gpgv(tmp: Path, cert: bytes, *files: Path) -> subprocess.CompletedProcess:
    kr = tmp / "kr.gpg"
    kr.write_bytes(cert)
    return subprocess.run(["gpgv", "--keyring", str(kr), *map(str, files)], capture_output=True, text=True)


def make_deb(tmp: Path, name: str, version: str, arch: str = "amd64", compress: str = "xz",
             payload: bytes = b"hello\n", extra: str = "") -> Path:
    if not HAVE_DPKG:
        pytest.skip("dpkg-deb not installed")
    root = tmp / f"build-{name}-{version}-{arch}-{compress}-{hashlib.sha256(payload).hexdigest()[:6]}"
    (root / "DEBIAN").mkdir(parents=True)
    (root / "usr/share" / name).mkdir(parents=True)
    (root / "usr/share" / name / "data").write_bytes(payload)
    (root / "DEBIAN/control").write_text(
        f"Package: {name}\nVersion: {version}\nArchitecture: {arch}\nMaintainer: TG11 <ops@example.invalid>\n"
        f"{extra}Description: test package {name}\n Long description line.\n .\n Second paragraph.\n")
    out = tmp / f"{name}_{version.split(':')[-1]}_{arch}_{compress}.deb"
    subprocess.run(["dpkg-deb", "--root-owner-group", f"-Z{compress}", "--build", str(root), str(out)],
                   check=True, capture_output=True)
    return out


@pytest.fixture
def apt(env):
    env.repo.create_repository("tg11", "hosted", "apt")
    env.repo.apt.generate_key("Alloy apt test key")
    with env.repo.db.connect() as conn:
        env.debpub = auth.create_token(conn, "debs", ["publish:alloy-*", "promote:alloy-*", "delete:alloy-*"])
    return env


def apt_upload(tc, token, repo, dist, *debs: Path, component="main"):
    return tc.post(f"/v1/apt/{repo}/upload",
                   files=[("files", (d.name, io.BytesIO(d.read_bytes()), "application/octet-stream")) for d in debs],
                   data={"dist": dist, "component": component},
                   headers={"Authorization": f"Bearer {token}"})


# --- OpenPGP ----------------------------------------------------------------------------------

@pytest.mark.skipif(not HAVE_GPGV, reason="gpgv not installed")
def test_openpgp_signatures_verify_with_gpgv(tmp_path):
    k = SigningKey.generate("Alloy test")
    text = "Origin: TG11\n-starts with a dash\nSuite: stable\n"
    (tmp_path / "Release").write_text(text)
    (tmp_path / "Release.gpg").write_text(k.detached(text.encode()))
    (tmp_path / "InRelease").write_text(k.clearsign(text))
    r = gpgv(tmp_path, k.certificate(), tmp_path / "Release.gpg", tmp_path / "Release")
    assert r.returncode == 0, r.stderr
    assert k.fingerprint in r.stderr
    r = gpgv(tmp_path, k.certificate(), tmp_path / "InRelease")
    assert r.returncode == 0, r.stderr
    # Tampering is caught.
    (tmp_path / "Release").write_text(text.replace("stable", "unstable"))
    assert gpgv(tmp_path, k.certificate(), tmp_path / "Release.gpg", tmp_path / "Release").returncode != 0
    other = SigningKey.generate("other")
    assert gpgv(tmp_path, other.certificate(), tmp_path / "InRelease").returncode != 0


def test_openpgp_key_roundtrip(tmp_path):
    k = SigningKey.generate("Alloy test")
    k.save(tmp_path / "apt.key")
    assert (tmp_path / "apt.key").stat().st_mode & 0o777 == 0o600
    k2 = SigningKey.load(tmp_path / "apt.key")
    assert k2.fingerprint == k.fingerprint == certificate_fingerprint(k.armored_certificate())
    assert certificate_fingerprint(k.certificate()) == k.fingerprint
    assert len(k.fingerprint) == 40


# --- .deb parsing -----------------------------------------------------------------------------

@pytest.mark.parametrize("compress", ["xz", "gzip", "zstd"])
def test_deb_control_all_compressions(tmp_path, compress):
    deb = make_deb(tmp_path, "alloy-hello", "1:1.2.3-1", compress=compress)
    info = DebInfo.from_control(deb_control(deb))
    assert (info.package, info.version, info.architecture) == ("alloy-hello", "1:1.2.3-1", "amd64")
    assert info.pool_path("main") == "pool/main/a/alloy-hello/alloy-hello_1.2.3-1_amd64.deb"
    assert " .\n Second paragraph." in info.control_text()


def test_pool_path_lib_prefix_and_source():
    info = DebInfo.from_control("Package: libfoo1\nVersion: 2\nArchitecture: all\nSource: libfoo (2)\n")
    assert info.pool_path("main") == "pool/main/libf/libfoo/libfoo1_2_all.deb"


def test_bad_control_rejected(tmp_path):
    with pytest.raises(AlloyError):
        DebInfo.from_control("Package: ../evil\nVersion: 1\nArchitecture: amd64\n")
    with pytest.raises(AlloyError):
        DebInfo.from_control("Package: ok\nVersion: 1/2\nArchitecture: amd64\n")
    (tmp_path / "x.deb").write_bytes(b"not a deb")
    with pytest.raises(AlloyError):
        deb_control(tmp_path / "x.deb")
    assert parse_deb822("A: 1\nB:\n x\n y\n") == [("A", "1"), ("B", "\n x\n y")]


# --- hosted -----------------------------------------------------------------------------------

@pytest.mark.skipif(not HAVE_GPGV, reason="gpgv not installed")
def test_hosted_upload_index_and_signature(apt):
    deb = make_deb(apt.tmp, "alloy-hello", "1.0-1")
    alldeb = make_deb(apt.tmp, "alloy-data", "3", arch="all")
    r = apt_upload(apt.tc, apt.debpub, "tg11", "stable", deb, alldeb)
    assert r.status_code == 201, r.text
    assert {p["status"] for p in r.json()["packages"]} == {"added"}

    inrel = apt.tc.get("/apt/tg11/dists/stable/InRelease")
    assert inrel.status_code == 200
    cert = apt.tc.get("/apt/keys/alloy.gpg").content
    (apt.tmp / "InRelease").write_bytes(inrel.content)
    assert gpgv(apt.tmp, cert, apt.tmp / "InRelease").returncode == 0
    rel = apt.tc.get("/apt/tg11/dists/stable/Release").content
    (apt.tmp / "Release").write_bytes(rel)
    (apt.tmp / "Release.gpg").write_bytes(apt.tc.get("/apt/tg11/dists/stable/Release.gpg").content)
    assert gpgv(apt.tmp, cert, apt.tmp / "Release.gpg", apt.tmp / "Release").returncode == 0

    text = rel.decode()
    assert "Architectures: amd64 arm64" in text and "Valid-Until:" in text and "Components: main" in text
    # Every index listed in Release matches what is served.
    sha_section = text.split("SHA256:\n")[1]
    for line in sha_section.strip().splitlines():
        digest, size, path = line.split()
        body = apt.tc.get(f"/apt/tg11/dists/stable/{path}").content
        assert hashlib.sha256(body).hexdigest() == digest and len(body) == int(size)

    pk = apt.tc.get("/apt/tg11/dists/stable/main/binary-arm64/Packages").text
    assert "Package: alloy-data" in pk and "Package: alloy-hello" not in pk  # arch all goes everywhere
    pk = gzip.decompress(apt.tc.get("/apt/tg11/dists/stable/main/binary-amd64/Packages.gz").content).decode()
    stanza = next(s for s in pk.split("\n\n") if "Package: alloy-hello" in s)
    fields = dict(l.split(": ", 1) for l in stanza.splitlines() if ": " in l and not l.startswith(" "))
    assert fields["Filename"] == "pool/main/a/alloy-hello/alloy-hello_1.0-1_amd64.deb"
    got = apt.tc.get(f"/apt/tg11/{fields['Filename']}")
    assert got.status_code == 200 and got.content == deb.read_bytes()
    assert hashlib.sha256(got.content).hexdigest() == fields["SHA256"]

    page = apt.tc.get("/apt/tg11/")
    assert page.status_code == 200 and "alloy-hello" in page.text
    assert "tg11" in apt.tc.get("/").text


def test_hosted_rules(apt):
    deb = make_deb(apt.tmp, "alloy-hello", "1.0-1")
    assert apt_upload(apt.tc, apt.debpub, "tg11", "testing", deb).status_code == 201
    # Same file again: no-op.
    r = apt_upload(apt.tc, apt.debpub, "tg11", "testing", deb)
    assert r.status_code == 201 and r.json()["packages"][0]["status"] == "unchanged"
    # Same version, different bytes: refused, in the same dist and in another one (shared pool).
    other = make_deb(apt.tmp, "alloy-hello", "1.0-1", payload=b"different\n")
    assert apt_upload(apt.tc, apt.debpub, "tg11", "testing", other).status_code == 409
    assert apt_upload(apt.tc, apt.debpub, "tg11", "stable", other).status_code == 409
    # Scope: build token may only publish misery-*.
    nope = make_deb(apt.tmp, "something-else", "1")
    assert apt_upload(apt.tc, apt.debpub, "tg11", "testing", nope).status_code == 403
    assert apt_upload(apt.tc, "", "tg11", "testing", deb).status_code == 403
    # Not an apt hosted repo / bad dist name.
    assert apt_upload(apt.tc, apt.admin, "raw", "testing", deb).status_code == 404
    assert apt_upload(apt.tc, apt.admin, "tg11", "../x", deb).status_code == 400
    # Raw publishing cannot target an apt repository.
    assert upload(apt.tc, apt.admin, "misery-x", "1", {"a.txt": b"x"}, repository="tg11").status_code == 404

    # Promote testing -> stable, then remove from testing; the blob stays because stable uses it.
    r = apt.tc.post("/v1/apt/tg11/dists/stable/copy", json={"package": "alloy-hello", "version": "1.0-1", "from": "testing"},
                    headers={"Authorization": f"Bearer {apt.debpub}"})
    assert r.status_code == 200 and r.json()["copied"] == 1
    r = apt.tc.delete("/v1/apt/tg11/dists/testing/packages/alloy-hello", params={"version": "1.0-1"},
                      headers={"Authorization": f"Bearer {apt.debpub}"})
    assert r.status_code == 200 and r.json()["removed"] == 1
    assert "alloy-hello" not in apt.tc.get("/apt/tg11/dists/testing/main/binary-amd64/Packages").text
    assert "alloy-hello" in apt.tc.get("/apt/tg11/dists/stable/main/binary-amd64/Packages").text
    assert apt.tc.get("/apt/tg11/pool/main/a/alloy-hello/alloy-hello_1.0-1_amd64.deb").status_code == 200
    apt.repo.apt.remove(auth.Principal(0, "cli", ["admin"]), "tg11", "stable", "alloy-hello")
    assert apt.tc.get("/apt/tg11/pool/main/a/alloy-hello/alloy-hello_1.0-1_amd64.deb").status_code == 404
    assert not apt.repo.db.connect().execute("SELECT 1 FROM apt_packages").fetchone()


def test_page_offers_keyring_package(apt):
    assert "Enabled" in apt.tc.get("/apt/tg11/").text
    assert "archive-keyring" not in apt.tc.get("/apt/tg11/").text
    deb = make_deb(apt.tmp, "alloy-archive-keyring", "1", arch="all")
    assert apt_upload(apt.tc, apt.debpub, "tg11", "stable", deb).status_code == 201
    page = apt.tc.get("/apt/tg11/").text
    assert "apt/tg11/pool/main/a/alloy-archive-keyring/alloy-archive-keyring_1_all.deb" in page


def test_blob_shared_between_raw_and_apt_survives(apt):
    deb = make_deb(apt.tmp, "alloy-hello", "1.0-1")
    assert upload(apt.tc, apt.admin, "misery-same", "1", {"x.deb": deb.read_bytes()}).status_code == 201
    assert apt_upload(apt.tc, apt.debpub, "tg11", "stable", deb).status_code == 201
    assert apt.tc.delete("/v1/packages/misery-same/versions/1",
                         headers={"Authorization": f"Bearer {apt.admin}"}).status_code == 200
    assert apt.tc.get("/apt/tg11/pool/main/a/alloy-hello/alloy-hello_1.0-1_amd64.deb").status_code == 200


def test_valid_until_resign(apt):
    deb = make_deb(apt.tmp, "alloy-hello", "1.0-1")
    apt_upload(apt.tc, apt.debpub, "tg11", "stable", deb)
    assert apt.repo.apt.resign_if_needed() == []
    with apt.repo.db.connect() as conn:
        conn.execute("UPDATE apt_dists SET valid_until='2000-01-01T00:00:00Z'")
    assert apt.repo.resign_if_needed()[-1] == "apt:tg11/stable"
    row = apt.repo.db.connect().execute("SELECT valid_until FROM apt_dists").fetchone()
    assert row["valid_until"] > "2001"


def test_key_rotation_resigns(apt):
    deb = make_deb(apt.tmp, "alloy-hello", "1.0-1")
    apt_upload(apt.tc, apt.debpub, "tg11", "stable", deb)
    old = apt.repo.apt.signing_key().fingerprint
    with pytest.raises(AlloyError):
        apt.repo.apt.generate_key()
    new = apt.repo.apt.generate_key(force=True).fingerprint
    assert new != old
    assert apt.tc.get("/apt/keys/alloy.asc").headers["x-alloy-fingerprint"] == new
    if HAVE_GPGV:
        (apt.tmp / "InRelease").write_bytes(apt.tc.get("/apt/tg11/dists/stable/InRelease").content)
        assert gpgv(apt.tmp, apt.tc.get("/apt/keys/alloy.gpg").content, apt.tmp / "InRelease").returncode == 0


# --- root certification -----------------------------------------------------------------------

def _root_v2(env, fprs):
    return md.sign("root", md.build_root(2, md.utcnow() + md.dt.timedelta(days=365), {
        "root": [env.root_key.public_only()],
        "release": [env.repo.online_key("release").public_only()],
        "timestamp": [env.repo.online_key("timestamp").public_only()],
    }, openpgp={"apt": fprs}), [env.root_key])


def test_root_certifies_apt_key_and_client_checks_it(apt):
    c = Client("http://testserver", state_dir=apt.tmp / "client", transport=TestTransport(apt.tc))
    c.bootstrap(fingerprint=md.root_fingerprint(apt.root))
    with pytest.raises(TrustError, match="does not certify"):
        c.apt_key()

    # A root naming a key the server does not hold is refused at import.
    with pytest.raises(AlloyError):
        apt.repo.import_root(_root_v2(apt, [SigningKey.generate("x").fingerprint]))

    fpr = apt.repo.apt.signing_key().fingerprint
    apt.repo.import_root(_root_v2(apt, [fpr]))
    got, body = c.apt_key()
    assert got == [fpr] and body.startswith(b"-----BEGIN PGP PUBLIC KEY BLOCK-----")

    # Server swaps in an uncertified key: the client refuses it.
    apt.repo.apt.generate_key(force=True)
    with pytest.raises(TrustError, match="not certified"):
        c.apt_key()


# --- proxy ------------------------------------------------------------------------------------

class Upstream:
    def __init__(self):
        self.files = {
            "/ubuntu/dists/noble/InRelease": b"signed by ubuntu v1",
            "/ubuntu/pool/main/h/hello/hello_2.10-3_amd64.deb": b"D" * 300_000,
            "/ubuntu/dists/noble/main/binary-amd64/by-hash/SHA256/" + "a" * 64: b"index",
        }
        self.hits: list[tuple[str, dict]] = []
        self.down = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.hits.append((request.url.path, dict(request.headers)))
        if self.down:
            raise httpx.ConnectError("down")
        body = self.files.get(request.url.path)
        if body is None:
            return httpx.Response(404)
        etag = '"' + hashlib.sha256(body).hexdigest()[:16] + '"'
        if request.headers.get("if-none-match") == etag:
            return httpx.Response(304)
        return httpx.Response(200, stream=httpx.ByteStream(body), headers={"ETag": etag, "Content-Length": str(len(body))})


@pytest.fixture
def proxy(env):
    up = Upstream()
    env.repo.create_repository("ubuntu", "proxy", "apt", config={"upstream": "http://archive.example/ubuntu/"})
    app = create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(up.handler))
    env.ptc = TestClient(app)
    env.up = up
    return env


@pytest.mark.parametrize("name, upstream, suites, components, keyring", [
    ("debian", "http://deb.debian.org/debian", "trixie trixie-updates",
     "main contrib non-free non-free-firmware", "debian"),
    ("debian-security", "http://deb.debian.org/debian-security/", "trixie-security",
     "main contrib non-free non-free-firmware", "debian"),
    ("ubuntu", "http://archive.example/ubuntu", "noble noble-updates noble-backports",
     "main restricted universe multiverse", "ubuntu"),
])
def test_proxy_page_example_fits_the_distribution(env, name, upstream, suites, components, keyring):
    env.repo.create_repository(name, "proxy", "apt", config={"upstream": upstream})
    page = re.sub(r"<[^>]+>", "", env.tc.get(f"/apt/{name}/").text)
    assert (f"URIs: http://testserver/apt/{name}\nSuites: {suites}\nComponents: {components}\n"
            f"Signed-By: /usr/share/keyrings/{keyring}-archive-keyring.gpg\nEnabled: yes") in page


def test_proxy_caches_pool_files(proxy):
    path = "/apt/ubuntu/pool/main/h/hello/hello_2.10-3_amd64.deb"
    r = proxy.ptc.get(path)
    assert r.status_code == 200 and r.content == b"D" * 300_000 and r.headers["x-alloy-cache"] == "miss"
    proxy.up.down = True
    r = proxy.ptc.get(path)
    assert r.status_code == 200 and r.content == b"D" * 300_000 and r.headers["x-alloy-cache"] == "hit"
    assert len(proxy.up.hits) == 1
    # Range requests work on cached files (apt resumes partial downloads).
    r = proxy.ptc.get(path, headers={"Range": "bytes=0-9"})
    assert r.status_code == 206 and r.content == b"D" * 10


def test_proxy_revalidates_metadata(proxy):
    path = "/apt/ubuntu/dists/noble/InRelease"
    assert proxy.ptc.get(path).content == b"signed by ubuntu v1"
    assert proxy.ptc.get(path).headers["x-alloy-cache"] == "hit"  # within TTL
    with proxy.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2000-01-01T00:00:00Z'")
    r = proxy.ptc.get(path)
    assert r.headers["x-alloy-cache"] == "revalidated" and proxy.up.hits[-1][1].get("if-none-match")
    # Upstream changed.
    proxy.up.files["/ubuntu/dists/noble/InRelease"] = b"signed by ubuntu v2"
    with proxy.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2000-01-01T00:00:00Z'")
    assert proxy.ptc.get(path).content == b"signed by ubuntu v2"
    # Upstream down: stale copy rather than an error.
    proxy.up.down = True
    with proxy.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2000-01-01T00:00:00Z'")
    r = proxy.ptc.get(path)
    assert r.status_code == 200 and r.headers["x-alloy-cache"] == "stale" and r.content == b"signed by ubuntu v2"


def test_proxy_refuses_and_passes_errors(proxy):
    assert proxy.ptc.get("/apt/ubuntu/dists/noble/Nope").status_code == 404
    for bad in ("/apt/ubuntu/etc/passwd", "/apt/ubuntu/pool/../x", "/apt/ubuntu/dists/.hidden/x",
                "/apt/ubuntu/pool/%2e%2e/x", "/apt/ubuntu/pool/a//b"):
        assert proxy.ptc.get(bad).status_code == 404, bad
    proxy.up.down = True
    assert proxy.ptc.get("/apt/ubuntu/dists/noble/main/binary-amd64/Packages.xz").status_code == 502
    assert proxy.ptc.get("/apt/nosuch/dists/noble/InRelease").status_code == 404
    assert all(h[0].startswith("/ubuntu/") for h in proxy.up.hits)
    # Uploading to a proxy is refused.
    assert proxy.ptc.post("/v1/apt/ubuntu/upload", files=[("files", ("a.deb", b"x"))], data={"dist": "noble"},
                          headers={"Authorization": f"Bearer {proxy.admin}"}).status_code in (400, 404)


def test_classify():
    assert classify("pool/main/h/hello/hello.deb") == "immutable"
    assert classify("dists/noble/main/binary-amd64/by-hash/SHA256/" + "a" * 64) == "immutable"
    assert classify("dists/noble/InRelease") == "mutable"
    assert classify("dists/../InRelease") is None
    assert classify("README") is None


def test_proxy_prune(proxy):
    proxy.ptc.get("/apt/ubuntu/pool/main/h/hello/hello_2.10-3_amd64.deb")
    proxy.ptc.get("/apt/ubuntu/dists/noble/InRelease")
    n, freed = proxy.ptc.app.state.proxy.prune(max_bytes=100)
    assert n == 1 and freed == 300_000  # least recently used first, stops once under the limit
    with proxy.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET last_access='2000-01-01T00:00:00Z'")
    assert proxy.ptc.app.state.proxy.prune(unused_days=30)[0] == 1
    assert not list((proxy.cfg.cache_dir / "apt" / "ubuntu").rglob("*.deb"))


def test_proxy_needs_upstream(env):
    with pytest.raises(AlloyError):
        env.repo.create_repository("bad", "proxy", "apt")
    with pytest.raises(AlloyError):
        env.repo.create_repository("bad", "proxy", "apt", config={"upstream": "file:///etc"})
    with pytest.raises(AlloyError):
        env.repo.create_repository("bad", "group", "apt")

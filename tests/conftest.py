import io
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from alloy import metadata as md
from alloy.config import Config
from alloy.keys import HybridKey
from alloy.server import auth
from alloy.server.app import create_app
from alloy.server.service import Repository

# SHA2-128f signs ~25x faster than 128s; same family, so the hybrid rules are exercised fully.
FAST = ("ed25519", "slh-dsa-sha2-128f")


class TestTransport:
    """Lets alloy.client.api.Client talk to the app in-process."""

    def __init__(self, tc: TestClient):
        self.tc = tc

    def request(self, method, path, body=None, headers=None):
        r = self.tc.request(method, path, content=body, headers=headers or {})
        return r.status_code, r.content

    def download(self, path, out, headers=None):
        r = self.tc.get(path, headers=headers or {})
        if r.status_code == 200:
            out.write(r.content)
        return r.status_code


@pytest.fixture
def env(tmp_path):
    cfg = Config(data_dir=tmp_path / "data", public_url="http://testserver")
    repo = Repository(cfg)
    repo.create_repository("raw")
    root_key = HybridKey.generate("root", FAST)
    for role in ("release", "timestamp"):
        HybridKey.generate(role, FAST).save(cfg.key_dir / f"{role}.key", include_private=True)
    root = md.sign("root", md.build_root(1, md.utcnow() + md.dt.timedelta(days=365), {
        "root": [root_key.public_only()],
        "release": [repo.online_key("release").public_only()],
        "timestamp": [repo.online_key("timestamp").public_only()],
    }), [root_key])
    repo.import_root(root)
    with repo.db.connect() as conn:
        admin = auth.create_token(conn, "admin", ["admin"])
        build = auth.create_token(conn, "build", ["publish:misery-*"])
        promoter = auth.create_token(conn, "promoter", ["publish:misery-*", "promote:misery-*"])
    app = create_app(cfg, repo, resign_interval=0)
    tc = TestClient(app)

    class Env:
        pass

    e = Env()
    e.cfg, e.repo, e.tc, e.root, e.root_key = cfg, repo, tc, root, root_key
    e.admin, e.build, e.promoter = admin, build, promoter
    e.transport = TestTransport(tc)
    e.tmp = tmp_path
    return e


def upload(tc, token, package, version, files: dict, **fields):
    return tc.post(
        f"/v1/packages/{package}/versions/{version}",
        files=[("files", (n, io.BytesIO(b), "application/octet-stream")) for n, b in files.items()],
        data=fields,
        headers={"Authorization": f"Bearer {token}"},
    )

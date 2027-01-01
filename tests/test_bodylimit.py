import io

from conftest import upload

from alloy.server import bodylimit

BIG = b"q" * (bodylimit.FORM_BYTES + 1)


def form(path, data, **headers):
    return {"url": path, "files": [("files", ("f.bin", io.BytesIO(data)))], "headers": headers}


def test_big_forms_need_a_valid_token(env):
    for headers in ({}, {"Authorization": "Bearer alloy_nope"}):
        for path in ("/v1/packages/misery-a/versions/1", "/v1/apt/x/upload", "/support", "/auth/logout"):
            r = env.tc.post(**form(path, BIG, **headers))
            assert r.status_code == 413 and "valid Alloy token" in r.json()["error"], path
    assert env.tc.post(**form("/v1/packages/misery-a/versions/1", b"small")).status_code == 403
    assert upload(env.tc, env.build, "misery-a", "1", {"a.bin": BIG}, repository="raw").status_code == 201


def test_counted_without_a_length(env):
    def body():
        yield b"a=" + b"x" * 1000
        for _ in range(20):
            yield b"x" * 100_000
    r = env.tc.post("/support", content=body(), headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413


def test_routes_that_ask_for_the_token_first_answer_themselves(env):
    env.repo.create_repository("py", fmt="pypi")
    assert env.tc.post(**form("/pypi/py/", BIG)).status_code == 401


def test_other_bodies(env):
    env.repo.create_repository("npmjs", "proxy", "npm", config={"upstream": "https://npm.example"})
    r = env.tc.post("/npm/npmjs/-/npm/v1/security/advisories/bulk", content=b"x" * (bodylimit.OTHER_BYTES + 1))
    assert r.status_code == 413

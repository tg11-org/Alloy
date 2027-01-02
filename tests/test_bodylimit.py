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


def test_the_rest_is_read_before_the_answer(monkeypatch):
    """A proxy in front gives up on an answer that comes while it is still sending."""
    import asyncio

    async def app(scope, receive, send):
        while (await receive()).get("more_body"):
            pass

    def run(pieces):
        todo = [{"type": "http.request", "body": b"x" * bodylimit.FORM_BYTES, "more_body": i < pieces - 1} for i in range(pieces)]
        sent = []

        async def receive():
            return todo.pop(0)

        async def send(message):
            sent.append(message)
        scope = {"type": "http", "method": "POST", "headers": [(b"content-type", b"multipart/form-data; boundary=x")]}
        asyncio.run(bodylimit.BodyLimitMiddleware(app, lambda t: None)(scope, receive, send))
        return len(todo), sent[0]["status"], (b"connection", b"close") in sent[0]["headers"]

    assert run(5) == (0, 413, False)
    monkeypatch.setattr(bodylimit, "DRAIN_BYTES", 3 * bodylimit.FORM_BYTES)
    assert run(9) == (5, 413, True)

"""A closed upstream response frees its connection right away, not at some later full garbage collection."""

import asyncio
import gc
import weakref

import httpx
import pytest

from alloy.config import Config
from alloy.server.netguard import upstream_client


class Stream(httpx.AsyncByteStream):
    """Stands in for a connection with received data still in its buffer."""

    closed = False

    async def __aiter__(self):
        for _ in range(4):
            yield b"x" * 10

    async def aclose(self):
        Stream.closed = True


@pytest.mark.parametrize("read", ["nothing", "one chunk", "everything", "redirect"])
def test_closed_response_releases_its_connection(tmp_path, read):
    refs = []

    def handler(request):
        stream = Stream()
        refs.append(weakref.ref(stream))
        if request.url.path == "/moved":
            return httpx.Response(302, headers={"Location": "/file"}, stream=stream)
        return httpx.Response(200, stream=stream)

    async def go():
        client = upstream_client(Config(data_dir=tmp_path), httpx.MockTransport(handler), follow_redirects=True)
        url = "http://up.example/" + ("moved" if read == "redirect" else "file")
        resp = await client.send(client.build_request("GET", url), stream=True)
        if read == "one chunk":
            chunks = resp.aiter_raw()
            assert await chunks.__anext__() == b"x" * 10
            await chunks.aclose()
        elif read != "nothing":
            assert b"".join([c async for c in resp.aiter_raw()]) == b"x" * 40
        await resp.aclose()
        await client.aclose()

    Stream.closed = False
    gc.collect()
    gc.disable()
    try:
        asyncio.run(go())
        assert Stream.closed
        assert len(refs) == (2 if read == "redirect" else 1)
        assert [r() for r in refs] == [None] * len(refs)
    finally:
        gc.enable()

"""The async session APIs must not fetch signing keys on the caller's event loop (issue #653)."""

import asyncio
import time

import pytest

from supertokens_python.recipe.session import access_token, jwks


def test_a_cache_hit_is_answered_without_a_thread(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(jwks, "find_matching_keys_in_cache", lambda _kid: ["cached"])

    def fail(*_args, **_kwargs):
        raise AssertionError("a cache hit must not fetch the keys")

    monkeypatch.setattr(jwks, "get_latest_keys", fail)

    assert asyncio.run(jwks.get_latest_keys_async(object(), "kid")) == ["cached"]


def test_a_fetch_runs_off_the_event_loop(monkeypatch: pytest.MonkeyPatch):
    """A 200 ms key fetch must leave the loop free to run a 20 ms timer meanwhile."""
    monkeypatch.setattr(jwks, "find_matching_keys_in_cache", lambda _kid: None)

    def slow_fetch(_config, _kid=None):
        time.sleep(0.2)
        return ["fetched"]

    monkeypatch.setattr(jwks, "get_latest_keys", slow_fetch)

    async def measure():
        loop = asyncio.get_running_loop()
        ticked = loop.create_future()
        started = loop.time()

        def tick():
            if not ticked.done():
                ticked.set_result(loop.time() - started)

        loop.call_later(0.02, tick)
        keys = await jwks.get_latest_keys_async(object(), "kid")
        return keys, await ticked

    keys, tick_delay = asyncio.run(measure())

    assert keys == ["fetched"]
    # The timer ran while the fetch was in a worker thread, not after it.
    assert tick_delay < 0.15


def test_the_access_token_helper_fetches_through_the_async_path(
    monkeypatch: pytest.MonkeyPatch,
):
    seen = []

    async def fake_get_latest_keys_async(_config, kid=None):
        seen.append(kid)
        return ["async-key"]

    class JWTInfo:
        version = 3
        kid = "the-kid"

    monkeypatch.setattr(
        access_token, "get_latest_keys_async", fake_get_latest_keys_async
    )

    def fail_sync_fetch(*_args, **_kwargs):
        raise AssertionError("the async path must not use the synchronous fetch")

    monkeypatch.setattr(access_token, "get_latest_keys", fail_sync_fetch)

    # A v3 token with an unknown key id stops right after the keys are read, which is all this
    # test needs: the fetch went through the async path.
    with pytest.raises(Exception):
        asyncio.run(
            access_token.get_info_from_access_token_async(object(), JWTInfo(), False)
        )

    assert seen == ["the-kid"]

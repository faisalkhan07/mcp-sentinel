import time

import pytest

from sentinel.gateway.auth import SentinelTokenVerifier, issue_token

SECRET = "test-secret-at-least-16-chars"


@pytest.fixture
def verifier():
    return SentinelTokenVerifier(SECRET)


async def test_valid_token_returns_identity_and_scopes(verifier):
    token = issue_token("agent-1", ["notes:read"], SECRET)
    access = await verifier.verify_token(token)
    assert access is not None
    assert access.client_id == "agent-1"
    assert access.scopes == ["notes:read"]


async def test_wrong_secret_is_rejected(verifier):
    token = issue_token("agent-1", ["notes:read"], "another-secret-16-chars!")
    assert await verifier.verify_token(token) is None


async def test_expired_token_is_rejected(verifier):
    token = issue_token("agent-1", ["notes:read"], SECRET, ttl_seconds=-10)
    assert await verifier.verify_token(token) is None


async def test_tampered_payload_is_rejected(verifier):
    """Attacker re-signs nothing, just swaps the payload to grant themselves write access."""
    good = issue_token("agent-1", ["notes:read"], SECRET)
    evil = issue_token("agent-1", ["notes:read", "notes:write"], SECRET)
    forged = evil.split(".")[0] + "." + good.split(".")[1]  # evil payload + good signature
    assert await verifier.verify_token(forged) is None


@pytest.mark.parametrize("junk", ["", "abc", "a.b", "a.b.c", "....", "💥.💥", "e30.e30"])
async def test_garbage_tokens_never_crash(verifier, junk):
    assert await verifier.verify_token(junk) is None


def test_short_secret_is_refused():
    with pytest.raises(ValueError):
        SentinelTokenVerifier("short")


async def test_token_just_before_expiry_still_valid(verifier):
    token = issue_token("agent-1", ["notes:read"], SECRET, ttl_seconds=60)
    assert await verifier.verify_token(token) is not None
    assert time.time() < 1e11  # sanity: epoch seconds, not ms

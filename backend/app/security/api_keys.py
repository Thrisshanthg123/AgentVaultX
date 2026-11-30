"""Agent API key generation, Argon2id hashing, prefix lookup, and timing-safe verification."""

import secrets
from typing import Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Agent
from app.security.passwords import (
    hash_password,
    verify_password,
    verify_password_constant_time,
)

API_KEY_SCHEME_PREFIX = "avx_"
API_KEY_LOOKUP_PREFIX_LENGTH = 16
API_KEY_TOKEN_BYTES = 32


def generate_agent_api_key() -> Tuple[str, str, str]:
    """Generate a cryptographically random API key and return `(raw_key, lookup_prefix, key_hash)`.

    The plaintext `raw_key` is returned to the caller once and MUST NEVER be persisted or logged.
    """
    raw_key = f"{API_KEY_SCHEME_PREFIX}{secrets.token_urlsafe(API_KEY_TOKEN_BYTES)}"
    lookup_prefix = raw_key[:API_KEY_LOOKUP_PREFIX_LENGTH]
    key_hash = hash_password(raw_key)
    return raw_key, lookup_prefix, key_hash


def authenticate_agent_by_api_key(
    db: Session,
    raw_api_key: Optional[str],
) -> Optional[Agent]:
    """Identify and verify an active, non-revoked Agent from its raw API key.

    Uses indexed `api_key_prefix` lookup followed by Argon2id verification, with a dummy
    Argon2 hash fallback when no prefix matches so timing does not leak prefix existence.
    Returns `None` for missing, malformed, unknown, wrong, revoked, or inactive keys.
    """
    if not raw_api_key or not isinstance(raw_api_key, str):
        verify_password_constant_time("invalid_agent_api_key_placeholder", None)
        return None

    candidate_key = raw_api_key.strip()
    if (
        not candidate_key.startswith(API_KEY_SCHEME_PREFIX)
        or len(candidate_key) < API_KEY_LOOKUP_PREFIX_LENGTH + 8
    ):
        verify_password_constant_time(candidate_key or "invalid_agent_api_key_placeholder", None)
        return None

    lookup_prefix = candidate_key[:API_KEY_LOOKUP_PREFIX_LENGTH]
    candidates = (
        db.execute(select(Agent).where(Agent.api_key_prefix == lookup_prefix))
        .scalars()
        .all()
    )
    if not candidates:
        verify_password_constant_time(candidate_key, None)
        return None

    matched_agent: Optional[Agent] = None
    for agent in candidates:
        if verify_password(candidate_key, agent.api_key_hash):
            matched_agent = agent
            break

    if matched_agent is None:
        return None

    if not matched_agent.is_active or matched_agent.revoked_at is not None:
        return None

    return matched_agent

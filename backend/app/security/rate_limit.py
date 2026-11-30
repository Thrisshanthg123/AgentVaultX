"""Rate limiting (slowapi) and failed-login lockout tracking."""

from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Dict, Tuple

from slowapi import Limiter
from slowapi.util import get_remote_address

from app.config import get_settings


def get_auth_rate_limit() -> str:
    """Dynamic rate limit string for authentication endpoints from Settings."""
    return get_settings().RATE_LIMIT_AUTH


def get_default_rate_limit() -> str:
    """Dynamic rate limit string for agent query evaluation and API endpoints from Settings."""
    return get_settings().RATE_LIMIT_DEFAULT


limiter = Limiter(key_func=get_remote_address)

# Fallback tracker for repeated failures against unknown usernames so lockout
# behavior does not leak whether a username exists in the database.
_unknown_lockout_lock = Lock()
_unknown_failed_attempts: Dict[str, Tuple[int, datetime | None]] = {}


def check_unknown_user_locked(username: str) -> bool:
    """Return True if an unknown username key is currently in temporary lockout."""
    key = username.strip().lower()
    now = datetime.now(timezone.utc)
    with _unknown_lockout_lock:
        entry = _unknown_failed_attempts.get(key)
        if not entry:
            return False
        attempts, locked_until = entry
        if locked_until and locked_until > now:
            return True
        if locked_until and locked_until <= now:
            _unknown_failed_attempts.pop(key, None)
        return False


def record_unknown_user_failure(username: str) -> bool:
    """Increment failure count for an unknown username; return True if newly locked."""
    settings = get_settings()
    key = username.strip().lower()
    now = datetime.now(timezone.utc)
    with _unknown_lockout_lock:
        attempts, locked_until = _unknown_failed_attempts.get(key, (0, None))
        if locked_until and locked_until <= now:
            attempts = 0
            locked_until = None
        attempts += 1
        if attempts >= settings.LOGIN_MAX_FAILED_ATTEMPTS:
            locked_until = now + timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
            _unknown_failed_attempts[key] = (attempts, locked_until)
            return True
        _unknown_failed_attempts[key] = (attempts, None)
        return False


def reset_rate_limit_and_lockout_state() -> None:
    """Reset in-memory rate-limiter storage and unknown-user lockout state (for tests)."""
    try:
        limiter.reset()
    except Exception:
        pass
    with _unknown_lockout_lock:
        _unknown_failed_attempts.clear()

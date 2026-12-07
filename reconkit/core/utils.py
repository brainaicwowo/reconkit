import re
import threading
import time
from functools import wraps
from typing import Any, Callable, TypeVar

T = TypeVar("T")

DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


def normalize_domain(target: str) -> str:
    """Strip scheme, port, and trailing slashes, then validate domain syntax."""
    cleaned = target.strip().lower()
    cleaned = re.sub(r"^https?://", "", cleaned)
    cleaned = cleaned.split("/")[0].split(":")[0].rstrip(".")

    if not DOMAIN_REGEX.match(cleaned):
        raise ValueError(f"Invalid target domain: '{target}'")

    return cleaned


class RateLimiter:
    """Thread-safe token/interval rate limiter for polite network requests."""

    def __init__(self, requests_per_second: float) -> None:
        self.min_interval = 1.0 / requests_per_second if requests_per_second > 0 else 0.0
        self._lock = threading.Lock()
        self._last_call = 0.0

    def wait(self) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_call
            if elapsed < self.min_interval:
                time.sleep(self.min_interval - elapsed)
            self._last_call = time.monotonic()


def retry_with_backoff(
    retries: int = 3,
    backoff_factor: float = 1.5,
    exceptions: tuple[type[Exception], ...] = (Exception,),
) -> Callable[[Callable[..., T]], Callable[..., T]]:
    """Decorator to retry transient network failures with exponential backoff."""

    def decorator(func: Callable[..., T]) -> Callable[..., T]:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> T:
            delay = 1.0
            for attempt in range(1, retries + 1):
                try:
                    return func(*args, **kwargs)
                except exceptions:
                    if attempt == retries:
                        raise
                    time.sleep(delay)
                    delay *= backoff_factor
            raise RuntimeError("Unreachable retry state")

        return wrapper

    return decorator

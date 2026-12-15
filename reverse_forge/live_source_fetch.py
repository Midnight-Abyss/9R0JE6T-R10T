"""Bounded HTTPS fetch helper for live-domain research snapshots."""
from __future__ import annotations

import time
import urllib.error
import urllib.request


class UpstreamFetchError(RuntimeError):
    """Raised when every pinned/approved upstream endpoint fails validation."""


def fetch_with_fallback(
    urls: list[str],
    user_agent: str,
    *,
    timeout: int = 180,
    retries_per_url: int = 3,
    max_bytes: int = 64 * 1024 * 1024,
    reject_markers: tuple[str, ...] = (),
    reject_content_types: tuple[str, ...] = (),
    opener=None,
    sleeper=None,
) -> tuple[bytes, str, str]:
    if not urls:
        raise ValueError("at_least_one_https_url_required")
    open_url = opener or urllib.request.urlopen
    sleep = sleeper or time.sleep
    failures = []

    for url in urls:
        if not url.lower().startswith("https://"):
            failures.append(f"{url}:non_https_source_rejected")
            continue
        for attempt in range(retries_per_url):
            try:
                request = urllib.request.Request(url, headers={"User-Agent": user_agent})
                with open_url(request, timeout=timeout) as response:
                    status = getattr(response, "status", 200)
                    content_type = response.headers.get("Content-Type", "")
                    final_url = response.geturl()
                    body = response.read(max_bytes + 1)
                if status != 200:
                    raise UpstreamFetchError(f"http_status:{status}")
                if not final_url.lower().startswith("https://"):
                    raise UpstreamFetchError("non_https_redirect_rejected")
                if len(body) > max_bytes:
                    raise UpstreamFetchError(f"response_exceeds_limit:{max_bytes}")
                lowered = body[:16384].decode("utf-8", "replace").lower()
                marker = next((item for item in reject_markers if item.lower() in lowered), None)
                if marker:
                    raise UpstreamFetchError(f"upstream_error_marker:{marker}")
                bad_type = next((item for item in reject_content_types if item.lower() in content_type.lower()), None)
                if bad_type:
                    raise UpstreamFetchError(f"unexpected_content_type:{content_type}")
                return body, content_type, final_url
            except (TimeoutError, urllib.error.URLError, urllib.error.HTTPError, UpstreamFetchError) as exc:
                failures.append(f"{url}:attempt={attempt + 1}:{type(exc).__name__}:{exc}")
                if attempt + 1 < retries_per_url:
                    sleep(2 ** attempt)

    raise UpstreamFetchError("all_upstream_endpoints_failed:" + " | ".join(failures))

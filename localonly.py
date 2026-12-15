"""
Keep the dashboard's API usable only by the dashboard itself.

The server binds to 127.0.0.1, but a web page open in the same browser can
still reach it:

  * cross-site request forgery: any site can fire a POST at
    http://127.0.0.1:5000/... (a text/plain "simple request" needs no CORS
    preflight, and Flask's get_json(force=True) would happily parse it), e.g. to
    point `webhook_url` at itself and receive every future alert;
  * DNS rebinding: a hostile domain re-pointed at 127.0.0.1 is same-origin
    with itself, so it could read the API's answers too.

`allowed()` rejects both: the Host must be a loopback name (defeats
rebinding, for every request), and a state-changing request must not come
from another origin (Origin / Sec-Fetch-Site, which browsers always send on
cross-site writes). Tools like curl send neither header and still work.
"""

from __future__ import annotations

from urllib.parse import urlsplit

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _hostname(netloc: str) -> str:
    """Hostname of a Host header / netloc, without port or IPv6 brackets."""
    try:
        return (urlsplit("//" + netloc).hostname or "").lower()
    except ValueError:
        return ""


def allowed(method: str, host: str | None, origin: str | None,
            fetch_site: str | None) -> tuple[bool, str]:
    """(ok, reason) for one request."""
    if _hostname(host or "") not in LOOPBACK_HOSTS:
        return False, "NetAudit only answers on 127.0.0.1 / localhost."
    if method.upper() in SAFE_METHODS:
        return True, ""
    if fetch_site and fetch_site.lower() not in ("same-origin", "none"):
        return False, "Cross-site requests are refused."
    if origin:
        o = urlsplit(origin)
        if origin == "null" or o.netloc.lower() != (host or "").lower():
            return False, "Cross-site requests are refused."
    return True, ""

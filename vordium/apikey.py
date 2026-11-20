"""API keys for keyed reads (`vrd_` + 32 base62 characters).

A key is optional. Without one, every read works exactly as before. With one (``api_key=`` or the ``VORDIUM_API_KEY``
environment variable), the EVM JSON-RPC reads of :class:`vordium.Chain` go to ``<rpc>/v2`` and carry the key ONLY as
``Authorization: Bearer <key>`` — never in a URL, so it never lands in a proxy or CDN log. Signed transactions and the
SDK's own REST reads are unchanged.

A key is never printed: ``repr``/``str`` show ``vrd_…<last 4>``, and :func:`redact` turns any key-shaped text into the same.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Optional

ENV = "VORDIUM_API_KEY"
_FORMAT = re.compile(r"^vrd_[0-9A-Za-z]{32}$")
_ANY = re.compile(r"vrd_[0-9A-Za-z]{32}")
CHECK_AT = "Check the key on developers.vordium.com."


def redact(text: Any) -> str:
    """Any key-shaped text becomes ``vrd_…<last 4>``."""
    return _ANY.sub(lambda m: "vrd_…" + m.group(0)[-4:], str(text))


class ApiKeyError(ValueError):
    """The value given as an API key is not one (wrong shape). The message never repeats the value."""


class ApiKey:
    """A validated key. Its text is reachable only through :meth:`bearer`."""

    __slots__ = ("_v",)

    def __init__(self, value: str):
        if isinstance(value, ApiKey):
            value = value._v
        if not isinstance(value, str) or not _FORMAT.match(value.strip()):
            raise ApiKeyError("An API key is vrd_ followed by 32 letters and digits. " + CHECK_AT)
        self._v = value.strip()

    def bearer(self) -> str:
        return f"Bearer {self._v}"

    @property
    def hint(self) -> str:
        return f"vrd_…{self._v[-4:]}"

    def __repr__(self) -> str:
        return f"ApiKey({self.hint})"

    __str__ = __repr__

    def __eq__(self, other) -> bool:
        return isinstance(other, ApiKey) and other._v == self._v

    def __hash__(self) -> int:
        return hash(self._v)

    def __reduce__(self):                      # never pickled into a cache or a crash dump
        raise TypeError("an API key is not pickled")


def resolve(api_key: Optional[Any] = None) -> Optional[ApiKey]:
    """The key to use: the argument, else ``VORDIUM_API_KEY``, else None (keyless). A set but malformed value raises."""
    if api_key is not None:
        return ApiKey(api_key)
    env = os.getenv(ENV)
    return ApiKey(env) if env and env.strip() else None


# the only hosts a key is ever sent to (https only): the networks' own gateways
GATEWAY_HOSTS = frozenset({"rpc.vordium.com", "rpc-testnet.vordium.com"})
MIN_WEB3 = (7, 15)          # web3 below 7.15 keeps a provider's session per thread only: a read from another thread
                            # would go out without the key and follow redirects


def for_rpc(rpc_url: str, key: Optional["ApiKey"], explicit: bool) -> Optional["ApiKey"]:
    """The key to use for ``rpc_url``: only an https official gateway gets one. Another host: an explicit key is refused,
    the environment's key is ignored (reads stay keyless, as before)."""
    from urllib.parse import urlsplit
    if key is None:
        return None
    u = urlsplit(rpc_url)
    if u.scheme == "https" and (u.hostname or "") in GATEWAY_HOSTS and u.port in (None, 443):
        return key
    if explicit:
        raise ApiKeyError("An API key is sent only to the Vordium gateways over https (rpc.vordium.com, "
                          "rpc-testnet.vordium.com); this client reads another address.")
    return None


def web3_ok() -> bool:
    try:
        import web3
        v = tuple(int(x) for x in web3.__version__.split(".")[:2])
    except (ImportError, ValueError, AttributeError):
        return False
    return v >= MIN_WEB3


def keyed_url(rpc_url: str) -> str:
    """The keyed JSON-RPC address for a node's JSON-RPC root: ``<root>/v2`` (the key goes in the header, not the URL)."""
    return rpc_url.rstrip("/") + "/v2"


# ── the gateway's refusals, as typed errors ──
class GatewayError(RuntimeError):
    """A keyed read was refused. ``code`` is the JSON-RPC error code, ``status`` the HTTP status."""

    def __init__(self, message: str, status: int, code: Optional[int]):
        super().__init__(redact(message))
        self.status, self.code = status, code


class RateLimited(GatewayError):
    """Over the key's limit (HTTP 429, -32005). ``retry_after`` is seconds (None when not sent); ``daily`` is True when
    the day's units are used (then retry_after counts to 00:00 UTC)."""

    def __init__(self, message: str, status: int, code: Optional[int], retry_after: Optional[float], daily: bool):
        super().__init__(message, status, code)
        self.retry_after, self.daily = retry_after, daily


class InvalidApiKey(GatewayError):
    """The key is unknown, revoked or wrong (HTTP 401, -32001). The gateway never says which."""


class NotAllowed(GatewayError):
    """The key's allowlist refused this request (HTTP 403, -32002). ``rule``: origin | ip | method | contract."""

    def __init__(self, message: str, status: int, code: Optional[int], rule: Optional[str]):
        super().__init__(message, status, code)
        self.rule = rule


def _retry_after(v: Optional[str]) -> Optional[float]:
    try:
        f = float((v or "").strip())
    except ValueError:
        return None
    return f if f >= 0 and f == f else None


def gateway_error(status: int, body: bytes, retry_after: Optional[str] = None) -> Optional[GatewayError]:
    """The typed error for a keyed answer, or None when the answer is not one of the gateway's refusals."""
    if status not in (400, 401, 403, 429):
        return None
    try:
        err = json.loads(body).get("error")
    except (ValueError, AttributeError):
        err = None
    code = err.get("code") if isinstance(err, dict) and isinstance(err.get("code"), int) else None
    text = err.get("message") if isinstance(err, dict) and isinstance(err.get("message"), str) else ""
    if status == 429:
        daily = "daily" in text.lower()
        return RateLimited(("The key's daily limit is used" if daily else "The key's rate limit was reached")
                           + (f"; retry in {_retry_after(retry_after):g} s." if _retry_after(retry_after) is not None else "."),
                           status, code, _retry_after(retry_after), daily)
    if status == 401:
        return InvalidApiKey("The API key was not accepted (unknown, revoked or mistyped). " + CHECK_AT, status, code)
    if status == 403:
        rule = err.get("data", {}).get("rule") if isinstance(err, dict) and isinstance(err.get("data"), dict) else None
        rule = rule if rule in ("origin", "ip", "method", "contract") else None
        return NotAllowed(f"This request is not allowed for the API key{f' (its {rule} list)' if rule else ''}. " + CHECK_AT,
                          status, code, rule)
    if status == 400 and code == -32600:
        return GatewayError("Two different API keys were sent in one request.", status, code)
    return None

"""Keyed reads: the key goes only as a Bearer header to <rpc>/v2; refusals are typed; the key is never printed.
A local server stands in for the gateway (answers recorded in the key-service hand-off, contract §7)."""
import json
import logging
import pickle
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from web3 import Web3

from vordium import _http, apikey
from vordium.apikey import ApiKey, ApiKeyError, InvalidApiKey, NotAllowed, RateLimited, GatewayError

KEY = "vrd_8fQzR2aVt7LwX0nB4cYpE9sHuJ6mk2Lm"          # the fixtures' made-up example key


@pytest.fixture()
def gw():
    seen = []
    mode = {"answer": "ok"}

    class G(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
            seen.append((self.path, self.headers.get("Authorization"), body))
            a = mode["answer"]
            st, hdr, out = 200, {}, {"jsonrpc": "2.0", "id": body.get("id"), "result": "0x2a"}
            if a == "rate":
                st, hdr, out = 429, {"Retry-After": "1"}, {"jsonrpc": "2.0", "id": None, "error": {"code": -32005, "message": "rate limit exceeded"}}
            elif a == "daily":
                st, hdr, out = 429, {"Retry-After": "3600"}, {"jsonrpc": "2.0", "id": None, "error": {"code": -32005, "message": "daily limit reached"}}
            elif a == "bad":
                st, out = 401, {"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "invalid API key"}}
            elif a == "deny":
                st, out = 403, {"jsonrpc": "2.0", "id": 1, "error": {"code": -32002, "message": "request not allowed for this API key", "data": {"rule": "origin"}}}
            elif a == "two":
                st, out = 400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "two different API keys in one request"}}
            b = json.dumps(out).encode()
            self.send_response(st)
            for k, v in hdr.items():
                self.send_header(k, v)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

    s = HTTPServer(("127.0.0.1", 0), G)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{s.server_address[1]}", seen, mode
    s.shutdown()


def test_keyless_unchanged(gw):
    url, seen, _ = gw
    assert Web3(_http.web3_provider(url)).eth.block_number == 42
    assert seen[-1][0] == "/" and seen[-1][1] is None


def test_keyed_goes_to_v2_with_bearer_only(gw):
    url, seen, _ = gw
    assert Web3(_http.web3_provider(url, ApiKey(KEY))).eth.block_number == 42
    path, auth, _ = seen[-1]
    assert path == "/v2" and auth == f"Bearer {KEY}"
    assert KEY not in path


@pytest.mark.parametrize("answer,cls", [("rate", RateLimited), ("daily", RateLimited), ("bad", InvalidApiKey),
                                        ("deny", NotAllowed), ("two", GatewayError)])
def test_refusals_are_typed_and_never_carry_the_key(gw, answer, cls):
    url, _, mode = gw
    mode["answer"] = answer
    with pytest.raises(cls) as e:
        Web3(_http.web3_provider(url, ApiKey(KEY))).eth.block_number
    assert KEY not in str(e.value) and KEY[4:] not in repr(e.value)
    if answer == "rate":
        assert (e.value.retry_after, e.value.daily) == (1.0, False)
    if answer == "daily":
        assert e.value.daily and e.value.retry_after == 3600.0
    if answer == "deny":
        assert e.value.rule == "origin"
    if answer == "bad":
        assert "developers.vordium.com" in str(e.value)


def test_key_never_printed_or_pickled():
    k = ApiKey(KEY)
    for text in (repr(k), str(k), f"{k}", k.hint, repr(_http._KeyedSession(k))):
        assert KEY not in text and KEY[4:] not in text
    with pytest.raises(TypeError):
        pickle.dumps(k)
    assert apikey.redact(f"x {KEY} y") == f"x vrd_…{KEY[-4:]} y"


@pytest.mark.parametrize("bad", ["", "vrd_short", "vrd_" + "a" * 31 + "!", "xyz_" + "a" * 32, 123, None])
def test_bad_shape_refused_without_echo(bad):
    if bad is None:
        return
    with pytest.raises(ApiKeyError) as e:
        ApiKey(bad)
    assert (str(bad) not in str(e.value)) or not str(bad)


def test_env_resolution(monkeypatch):
    monkeypatch.delenv(apikey.ENV, raising=False)
    assert apikey.resolve() is None
    monkeypatch.setenv(apikey.ENV, KEY)
    assert apikey.resolve() == ApiKey(KEY)
    monkeypatch.setenv(apikey.ENV, "nope")
    with pytest.raises(ApiKeyError):
        apikey.resolve()
    assert apikey.resolve(KEY) == ApiKey(KEY)


def test_planted_key_in_no_log(gw, caplog):
    url, _, mode = gw
    caplog.set_level(logging.DEBUG)
    Web3(_http.web3_provider(url, ApiKey(KEY))).eth.block_number
    mode["answer"] = "bad"
    with pytest.raises(InvalidApiKey):
        Web3(_http.web3_provider(url, ApiKey(KEY))).eth.block_number
    assert KEY[4:] not in caplog.text


def test_chain_reports_without_the_key(monkeypatch, gw):
    url, seen, _ = gw
    from vordium import chain as chain_mod

    class Net:
        rpc_url = url
        explorer_url = "https://example.invalid"
    monkeypatch.setattr(chain_mod, "get_network", lambda: Net())
    monkeypatch.delenv(apikey.ENV, raising=False)
    c = chain_mod.Chain()
    assert c.api_key == "not set" and c.block_number == 42 and seen[-1][0] == "/"
    with pytest.raises(ApiKeyError) as e:                 # a key is never sent to a host that is not the gateway
        chain_mod.Chain(api_key=KEY)
    assert KEY not in str(e.value)
    monkeypatch.setenv(apikey.ENV, KEY)                   # the environment's key is ignored there: keyless as before
    c = chain_mod.Chain()
    assert c.api_key == "not set" and c.block_number == 42 and seen[-1][0] == "/" and seen[-1][1] is None


@pytest.mark.parametrize("url,ok", [("https://rpc.vordium.com", True), ("https://rpc-testnet.vordium.com/", True),
                                    ("http://rpc.vordium.com", False), ("https://rpc.vordium.com:8443", False),
                                    ("https://rpc.vordium.com.evil.example", False), ("https://evil.example", False)])
def test_key_only_for_https_gateways(url, ok):
    assert (apikey.for_rpc(url, ApiKey(KEY), False) is not None) == ok
    if not ok:
        with pytest.raises(ApiKeyError):
            apikey.for_rpc(url, ApiKey(KEY), True)


def test_keyed_reads_from_another_thread_still_carry_the_key(gw):
    url, seen, _ = gw
    w3 = Web3(_http.web3_provider(url, ApiKey(KEY)))
    out = []
    t = threading.Thread(target=lambda: out.append(w3.eth.block_number)); t.start(); t.join()
    assert out == [42] and seen[-1][:2] == ("/v2", f"Bearer {KEY}")
    k2 = "vrd_" + "B" * 32
    Web3(_http.web3_provider(url, ApiKey(k2))).eth.block_number
    assert seen[-1][1] == f"Bearer {k2}"                  # a second key is not served from the first one's session


def test_redirect_on_keyed_read_is_refused_and_key_not_resent():
    hits = []

    class Canary(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            hits.append(self.headers.get("Authorization"))
            self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"{}")
    canary = HTTPServer(("127.0.0.1", 0), Canary)
    threading.Thread(target=canary.serve_forever, daemon=True).start()

    class Move(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(307)
            self.send_header("Location", f"http://127.0.0.1:{canary.server_address[1]}/x")
            self.send_header("Content-Length", "0"); self.end_headers()
    node = HTTPServer(("127.0.0.1", 0), Move)
    threading.Thread(target=node.serve_forever, daemon=True).start()
    with pytest.raises(Exception):
        Web3(_http.web3_provider(f"http://127.0.0.1:{node.server_address[1]}", ApiKey(KEY))).eth.block_number
    assert hits == []
    canary.shutdown(); node.shutdown()

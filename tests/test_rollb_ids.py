"""The release list names upgrades by id: ``activation_id`` / ``activations[].id`` (``named-agents``), with the earlier
``activation_key`` / ``activations[].key`` still read during the switch. On the main network a list naming no switch
is ``unknown`` (nothing is signed), never the legacy format.

Offline: fixtures only; :func:`read_signing_phase` is run with its reads replaced.
"""

import copy
import json
from pathlib import Path

import pytest

from vordium import rollb

CHAIN = 101101
G = "2c1c0679fa6ab8358f1d3e8d294a8d1c73ac2e2caf9079f1216abedc3d9fdf4f"
SPEC = {"genesisSha256": G}
TODAY = json.loads((Path(__file__).parent / "vectors" / "releases-sample.json").read_text())   # names other activations only
H = 6_000_000


def listing(*entries):
    r = copy.deepcopy(TODAY)
    for e in entries:
        r["releases"].insert(0, e)
    return r


def phase(releases, head=H, **kw):
    return rollb.signing_phase(releases, CHAIN, head, SPEC, G, **kw)


def test_the_id():
    assert rollb.ROLLB_ID == "named-agents"


@pytest.mark.parametrize("entry", [
    {"sha16": "x", "activation_id": "named-agents", "activation_height": H},
    {"sha16": "x", "activations": [{"id": "two-round-commit", "height": 845000}, {"id": "named-agents", "height": H}]},
    {"sha16": "x", "activation_key": "aa2007_activation_height", "activation_height": H},
    {"sha16": "x", "activations": [{"key": "aa2007_activation_height", "height": H}]},
])
def test_each_form_is_read(entry):
    p = phase(listing(entry))
    assert p.kind == "genesis-bound" and p.H == H, p
    assert phase(listing(entry), require_activation=True).kind == "genesis-bound"


def test_both_forms_at_the_same_height_agree():
    r = listing({"activation_id": "named-agents", "activation_height": H},
                {"activations": [{"key": "aa2007_activation_height", "height": H}]})
    assert phase(r).kind == "genesis-bound"


def test_both_forms_at_different_heights_refuse():
    r = listing({"activation_id": "named-agents", "activation_height": H},
                {"activation_key": "aa2007_activation_height", "activation_height": H + 1})
    p = phase(r)
    assert p.kind == "unknown" and "different heights" in p.reason


def test_an_id_without_a_valid_height_refuses():
    for bad in (None, -1, "6000000", 1.5, True):
        assert phase(listing({"activation_id": "named-agents", "activation_height": bad})).kind == "unknown", bad
        assert phase(listing({"activations": [{"id": "named-agents", "height": bad}]})).kind == "unknown", bad


def test_another_id_is_not_the_switch():
    r = listing({"activation_id": "two-round-commit", "activation_height": H},
                {"activations": [{"id": "bridge-vault", "height": H}]})
    assert phase(r).kind == "legacy"


def test_main_network_never_falls_back_to_legacy():
    p = phase(TODAY, require_activation=True)
    assert p.kind == "unknown" and p.reason == "the release list does not name the signing-format switch"
    assert "Nothing was signed" in rollb.refusal_text(p)
    with pytest.raises(rollb.SigningPaused):
        rollb.with_genesis_line(["Vordium", "Chain: 101101", "x"], p)
    assert phase(TODAY).kind == "legacy"                     # elsewhere: not scheduled


def test_reasons_name_no_setting():
    for r in (listing({"activation_id": "named-agents", "activation_height": None}),
              listing({"activation_id": "named-agents", "activation_height": H},
                      {"activation_id": "named-agents", "activation_height": H + 1})):
        p = phase(r)
        assert p.kind == "unknown" and "activation_height" not in p.reason and "aa2007" not in p.reason, p.reason


class _Net:
    def __init__(self, name, chain_id=CHAIN):
        self.name, self.chain_id = name, chain_id


# the main network by name, or unnamed but on its chain id (built from its pin, named by chain id): the switch is required;
# testnet and a hand-built network on another chain read "no switch named" as not scheduled
@pytest.mark.parametrize("name,chain_id,kind", [("mainnet", CHAIN, "unknown"), (None, CHAIN, "unknown"),
                                                ("testnet", 101102, "legacy"), (None, 424242, "legacy")])
def test_live_read_requires_the_switch_on_the_main_network(monkeypatch, name, chain_id, kind):
    from vordium import network
    release_list = dict(copy.deepcopy(TODAY), chain_id=chain_id)
    monkeypatch.setattr(network, "get_network", lambda: _Net(name, chain_id))
    monkeypatch.setattr(network, "api_base", lambda net: "https://rpc.example")
    monkeypatch.setattr(network, "default_spec_url", lambda: "https://rpc.example/network-spec.json")
    monkeypatch.setattr(network, "releases_url", lambda net, rpc=None: "https://rpc.example/releases.json")
    answers = {"https://rpc.example/releases.json": release_list, "https://rpc.example/network-spec.json": SPEC,
               "https://rpc.example/status": {"chain_head": H, "genesis_sha256": G}}
    monkeypatch.setattr(rollb, "_get_json", lambda url, timeout: answers[url])
    assert rollb.read_signing_phase().kind == kind


def test_live_read_with_a_chain_id_override_to_the_main_network(monkeypatch):
    from vordium import network
    monkeypatch.setattr(network, "get_network", lambda: _Net("testnet", 101102))
    monkeypatch.setattr(network, "api_base", lambda net: "https://rpc.example")
    monkeypatch.setattr(network, "default_spec_url", lambda: "https://rpc.example/network-spec.json")
    monkeypatch.setattr(network, "releases_url", lambda net, rpc=None: "https://rpc.example/releases.json")
    answers = {"https://rpc.example/releases.json": TODAY, "https://rpc.example/network-spec.json": SPEC,
               "https://rpc.example/status": {"chain_head": H, "genesis_sha256": G}}
    monkeypatch.setattr(rollb, "_get_json", lambda url, timeout: answers[url])
    assert rollb.read_signing_phase(chain_id=CHAIN).kind == "unknown"


def test_live_read_on_the_main_network_reads_the_id(monkeypatch):
    from vordium import network
    monkeypatch.setattr(network, "get_network", lambda: _Net("mainnet"))
    monkeypatch.setattr(network, "api_base", lambda net: "https://rpc.example")
    monkeypatch.setattr(network, "default_spec_url", lambda: "https://rpc.example/network-spec.json")
    monkeypatch.setattr(network, "releases_url", lambda net, rpc=None: "https://rpc.example/releases.json")
    answers = {"https://rpc.example/releases.json": listing({"activation_id": "named-agents", "activation_height": H}),
               "https://rpc.example/network-spec.json": SPEC,
               "https://rpc.example/status": {"chain_head": H + 5, "genesis_sha256": G}}
    monkeypatch.setattr(rollb, "_get_json", lambda url, timeout: answers[url])
    p = rollb.read_signing_phase()
    assert p.kind == "genesis-bound" and p.genesis == G

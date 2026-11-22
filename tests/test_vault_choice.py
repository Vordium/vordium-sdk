"""Deposit vault choice: only the vaults in use, and the lowest open vault first (same rule as the network's read service).

The fixture is the test network's vaults read with two vaults on one chain: vault 1 closed (its addresses replaced here),
vault 2 open."""
import copy
import json
from pathlib import Path

import pytest

from vordium import bridge_v4 as b
from vordium import live_vaults

READ = json.loads((Path(__file__).parent / "vectors" / "vaults-testnet-two.json").read_text())
V2 = "0x52460111936f2ff7c5a19ca207cc1a55e13b6310"


@pytest.fixture(autouse=True)
def _enabled():
    was = b.ENABLED
    b.ENABLED = True
    yield
    b.ENABLED = was


def test_testnet_lists_vault_2_only():
    v = b.read_vaults(READ, in_use=b.vaults_in_use(101102))
    assert v.ok and [x.id for x in v.vaults] == [2] and v.vaults[0].address.lower() == V2
    assert v.vaults[0].direct_open is True


def test_20_usdc_deposit_check_names_vault_2():
    v = b.read_vaults(READ, in_use=b.vaults_in_use(101102))
    c = b.deposit_check(v, 421614, 20_000_000)
    assert c.ok and c.vault_id == 2 and c.vault.lower() == V2 and c.kind == "direct"


def test_no_list_lowest_open_wins():
    v = b.read_vaults(READ)
    assert [x.id for x in v.vaults] == [1, 2]
    c = b.deposit_check(v, 421614, 20_000_000)
    assert c.ok and c.vault_id == 2
    rev = copy.deepcopy(READ)
    rev["vaults"].reverse()
    assert b.pick_deposit_vault(b.read_vaults(rev).vaults, 421614)[0].id == 2


def test_none_open_lowest_id():
    shut = copy.deepcopy(READ)
    for x in shut["vaults"]:
        x["deposits"]["direct"]["open"] = False
    assert b.pick_deposit_vault(b.read_vaults(shut).vaults, 421614)[0].id == 1


def test_retired_never_listed():
    r = copy.deepcopy(READ)
    r["vaults"][1]["retired"] = True
    assert [x.id for x in b.read_vaults(r).vaults] == [1]


def test_retired_list_never_listed():
    r = copy.deepcopy(READ)
    r["retired"] = [{"vault_id": 2, "retired_height": 1}]
    assert [x.id for x in b.read_vaults(r).vaults] == [1]


@pytest.mark.parametrize("bad", [{"2": 1}, [{"vaultId": 2}], [{"vault_id": "2a"}], ["x"]])
def test_retired_list_wrong_shape_refused(bad):
    r = copy.deepcopy(READ)
    r["retired"] = bad
    assert not b.read_vaults(r).ok


def test_cctp_only_and_no_vault():
    v = b.read_vaults(READ)
    p = b.pick_deposit_vault(v.vaults, 5042002, only="cctp")
    assert p is not None and p[1] == "cctp" and p[0].id == 1          # none open on CCTP: lowest id
    assert b.pick_deposit_vault(v.vaults, 1) is None


def test_in_use_needs_id_and_address():
    lst = b.vaults_in_use(101102)
    assert b.vault_in_use(2, "421614", V2, lst)
    assert not b.vault_in_use(2, "421614", "0x" + "1" * 40, lst)
    assert not b.vault_in_use(1, "421614", "0x" + "1" * 40, lst)
    assert not b.vault_in_use(7, "1", "0x" + "1" * 40, lst)          # a vault the list does not name, on any chain
    assert not b.vault_in_use(2, "1", V2, lst)                       # the right vault on another chain
    assert b.vault_in_use(7, "1", "0x" + "1" * 40, None)             # no list: every vault
    assert b.vaults_in_use(999) is None


def test_list_shape():
    assert set(live_vaults.NETWORK_CHAIN_IDS) == set(live_vaults.LIVE_VAULTS)
    assert live_vaults.LIVE_VAULTS["testnet"] == ((2, "421614", V2),)

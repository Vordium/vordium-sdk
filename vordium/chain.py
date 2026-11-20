from web3 import Web3

from . import _http
from .network import get_network


class Chain:
    """EVM JSON-RPC reads. ``api_key`` (or ``VORDIUM_API_KEY``): reads go to ``<rpc>/v2`` with the key as a Bearer header;
    a refusal raises :class:`~vordium.apikey.RateLimited`, :class:`~vordium.apikey.InvalidApiKey` or
    :class:`~vordium.apikey.NotAllowed`. Without a key nothing changes."""

    def __init__(self, api_key=None):
        from .apikey import ApiKeyError, for_rpc, resolve, web3_ok
        self._net = get_network()  # resolve_network() at client init
        self._key = for_rpc(self._net.rpc_url, resolve(api_key), explicit=api_key is not None)
        if self._key is not None and not web3_ok():
            raise ApiKeyError("Keyed reads need web3 7.15 or later (pip install -U web3); without the key, reads work as before.")
        self._w3 = Web3(_http.web3_provider(self._net.rpc_url, self._key))

    @property
    def api_key(self) -> str:
        """``"set (vrd_…<last 4>)"`` or ``"not set"`` — never the key."""
        return f"set ({self._key.hint})" if self._key else "not set"

    @property
    def connected(self) -> bool:
        return self._w3.is_connected()

    @property
    def block_number(self) -> int:
        return self._w3.eth.block_number

    @property
    def gas_price(self) -> float:
        return float(self._w3.from_wei(self._w3.eth.gas_price, 'gwei'))

    def get_balance(self, address: str) -> float:
        from .config import native_balance
        return native_balance(address)
        return float(self._w3.from_wei(raw, 'ether'))

    def get_transaction(self, tx_hash: str):
        return self._w3.eth.get_transaction(tx_hash)

    def get_block(self, number: int = None):
        if number is None:
            return self._w3.eth.get_block('latest')
        return self._w3.eth.get_block(number)

    def explorer_url(self, tx_hash: str) -> str:
        return f"{self._net.explorer_url}/tx/{tx_hash}"

    def __repr__(self):
        return f"Chain(block={self.block_number}, connected={self.connected})"

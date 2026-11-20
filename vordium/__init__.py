"""
Vordium SDK — Python library for AI agents on Vordium Chain.

Usage:
    from vordium import Agent
    agent = Agent(key_file="~/.vordium/<address>.key")   # a file written by `vordium init`
    print(agent.address)
    print(agent.balance)

Docs: https://docs.vordium.com
"""

# The network is discovered at runtime, never hardcoded. See vordium.network.
from .network import (
    Network,
    NetworkResolutionError,
    BridgeRefused,
    current_bridge,
    require_current_bridge,
    resolve_network,
    get_network,
    set_network,
    reset_network,
    use_network,
    api_base,
    NETWORKS,
    PinMismatch,
    PinWarning,
    RecordUnavailable,
    UnpinnedNetwork,
    signing_pin,
)
from .pins import PINS, Pin
from . import release_record
from .agent import Agent
from .wallet import Wallet, KeyFileError
from .chain import Chain
from .apikey import ApiKey, ApiKeyError, GatewayError, RateLimited, InvalidApiKey, NotAllowed
from .dex import Vordex

# Agent operator extension: session-key trading bounded by on-chain caps.
from .caps import (
    AgentCaps,
    AgentMode,
    CandidateOrder,
    CapError,
    OrderType,
    PlaceOrderType,
    Side,
    agent_cap_check,
    domain_separator,          # resolved at runtime
    place_order_digest,
    cancel_order_digest,
    modify_order_digest,
    set_agent_caps_digest,
    set_agent_mode_digest,
    set_tpsl_digest,
)
from .operator import AgentBox, Operator, SessionSigner

# Signing phase: the signing format switches at the activation height read live from releases.json.
from .rollb import SigningPhase, SigningPaused, read_signing_phase, signing_phase
from .names import InvalidAgentName, normalize_name, check_name, prepare_name, refusal_step, agent_display_name
from .agent_ops import registration, rename, set_policy, clear_lock, submit_body, sign_owner_op, sign_agent_policy
from .policy import PolicyV1, policy_problems, loosens, policy_from_read, lock_since_from_read
from .money import MoneyOpError, money_message, money_body, sign_money_op
from .referral import register_trader_message, register_code_message, claim_earnings_message, sign_referral_message

# The deposit bridge: deposits into the vault on Arbitrum (from Arbitrum or Arc) and withdrawals to Arbitrum.
from . import bridge_v4

# Market makers: signed batches, cancel-all, modify, Market Maker Protection, account reads and live feeds.
from .mm import (MarketMaker, MMError, Mmp, Refusal, Submitted, NonceClock, next_mmp_nonce, pair_specs, nonce_clock,
                 round_price, round_size, OpenOrder, Position)
from .network import NetworkMismatch
from .node_domain import NodeDomain, NodeIdentity, node_identity
from .feeds import Feeds, FeedError, SeqTracker, Book

# One nonce allocator per account and space; a resend that never signs twice for one intent.
from . import nonces
from .nonces import NonceAllocator, ClockOutOfWindow, DeliveryUnknown, ChainClock

# What a write whose answer was lost turned into, read from the node only.
from . import outcome
from .outcome import Outcome, PendingWrite, pending

# Exact order units on each market's tick and lot.
from . import units
from .units import OrderValueError, SpecsUnavailable, NO_RULES

# Builder codes: approve a builder's fee, orders that name a builder, claims; referral levels.
from . import builder
from .builder import BuilderOps, BuilderError, BuilderNotActive, ReferralLevel, referral_level

__version__ = "1.7.0"
__author__ = "Vordium"
__all__ = [
    "Agent", "Wallet", "KeyFileError", "Chain", "Vordex",
    # keyed reads (optional API key)
    "ApiKey", "ApiKeyError", "GatewayError", "RateLimited", "InvalidApiKey", "NotAllowed",
    # network discovery
    "Network", "NetworkResolutionError", "resolve_network", "get_network",
    "set_network", "reset_network", "use_network", "api_base", "NETWORKS",
    # the deposit bridge: only the address the live network spec names
    "BridgeRefused", "current_bridge", "require_current_bridge",
    # operator extension
    "SessionSigner", "AgentBox", "Operator",
    "AgentCaps", "AgentMode", "CandidateOrder", "CapError",
    "OrderType", "PlaceOrderType", "Side", "agent_cap_check", "domain_separator",
    "place_order_digest", "cancel_order_digest", "modify_order_digest",
    "set_agent_caps_digest", "set_agent_mode_digest", "set_tpsl_digest",
    # signing phase, agent names and policies, money and referral messages
    "SigningPhase", "SigningPaused", "read_signing_phase", "signing_phase",
    "InvalidAgentName", "normalize_name", "check_name", "prepare_name", "refusal_step", "agent_display_name",
    "registration", "rename", "set_policy", "clear_lock", "submit_body", "sign_owner_op", "sign_agent_policy",
    "PolicyV1", "policy_problems", "loosens", "policy_from_read", "lock_since_from_read",
    "MoneyOpError", "money_message", "money_body", "sign_money_op",
    "register_trader_message", "register_code_message", "claim_earnings_message", "sign_referral_message",
    # the deposit bridge (vault on Arbitrum)
    "bridge_v4",
    # market makers
    "MarketMaker", "MMError", "Mmp", "Refusal", "Submitted", "NonceClock", "next_mmp_nonce", "pair_specs",
    "nonce_clock", "round_price", "round_size", "OpenOrder", "Position", "NetworkMismatch", "NodeDomain", "NodeIdentity",
    "node_identity",
    # the identity of each named network: the signed release record, else the pins
    "release_record", "PINS", "Pin", "PinMismatch", "PinWarning", "RecordUnavailable", "UnpinnedNetwork", "signing_pin",
    "Feeds", "FeedError", "SeqTracker", "Book",
    # exact order units on each market's tick and lot
    "units", "OrderValueError", "SpecsUnavailable", "NO_RULES",
    # nonces and resends
    "nonces", "NonceAllocator", "ClockOutOfWindow", "DeliveryUnknown", "ChainClock",
    # the outcome of a write whose answer was lost
    "outcome", "Outcome", "PendingWrite", "pending",
    # builder codes and referral levels
    "builder", "BuilderOps", "BuilderError", "BuilderNotActive", "ReferralLevel", "referral_level",
]

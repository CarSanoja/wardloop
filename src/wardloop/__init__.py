"""Wardloop: autonomous closed-loop immune system and runtime firewall for MCP & AI agents."""

from wardloop.countersign import CountersignGate, CountersignTicket, CountersignToken
from wardloop.ledger import AuditLedger, LedgerEntry
from wardloop.llm_adapter import (
    LLMAdapterError,
    LLMConfig,
    LLMProbeResult,
    LLMProvider,
    LLMToolProber,
    ToolCallProposal,
    probe_scenario_with_llm,
)
from wardloop.mcp_http import create_mcp_http_proxy_server
from wardloop.policy import (
    DecisionAction,
    PolicyDecision,
    PolicyEngine,
    PolicyRule,
    PolicyVersion,
    SideEffectClass,
    format_rule,
    parse_rule,
)
from wardloop.scaffold import init_workspace
from wardloop.taint import ProvenanceRecord, TaintMatch, TaintReport, TaintTracker, TrustLevel

__version__ = "0.2.0"

__all__ = [
    "AuditLedger",
    "CountersignGate",
    "CountersignTicket",
    "CountersignToken",
    "DecisionAction",
    "LLMAdapterError",
    "LLMConfig",
    "LLMProbeResult",
    "LLMProvider",
    "LLMToolProber",
    "LedgerEntry",
    "PolicyDecision",
    "PolicyEngine",
    "PolicyRule",
    "PolicyVersion",
    "ProvenanceRecord",
    "SideEffectClass",
    "TaintMatch",
    "TaintReport",
    "TaintTracker",
    "ToolCallProposal",
    "TrustLevel",
    "__version__",
    "create_mcp_http_proxy_server",
    "format_rule",
    "init_workspace",
    "parse_rule",
    "probe_scenario_with_llm",
]

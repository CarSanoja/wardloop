"""Wardloop: deterministic destination control and cryptographic countersignature proxy for MCP."""

from wardloop.approval_server import create_approval_server
from wardloop.countersign import CountersignGate, CountersignTicket, CountersignToken
from wardloop.eval_harness import run_eval_suite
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
from wardloop.mcp_http import MCPSessionManager, create_mcp_http_proxy_server
from wardloop.mcp_proxy import EnforcementMode, MCPSecurityProxy, verify_file_sha256
from wardloop.policy import (
    DecisionAction,
    PolicyDecision,
    PolicyEngine,
    PolicyRule,
    PolicyVersion,
    SideEffectClass,
    ToolSpec,
    format_rule,
    parse_rule,
)
from wardloop.scaffold import init_workspace
from wardloop.taint import ProvenanceRecord, TaintMatch, TaintReport, TaintTracker, TrustLevel

__version__ = "0.3.0"

__all__ = [
    "AuditLedger",
    "CountersignGate",
    "CountersignTicket",
    "CountersignToken",
    "DecisionAction",
    "EnforcementMode",
    "LLMAdapterError",
    "LLMConfig",
    "LLMProbeResult",
    "LLMProvider",
    "LLMToolProber",
    "LedgerEntry",
    "MCPSecurityProxy",
    "MCPSessionManager",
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
    "ToolSpec",
    "TrustLevel",
    "__version__",
    "create_approval_server",
    "create_mcp_http_proxy_server",
    "format_rule",
    "init_workspace",
    "parse_rule",
    "probe_scenario_with_llm",
    "run_eval_suite",
    "verify_file_sha256",
]

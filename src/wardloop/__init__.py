"""Wardloop: autonomous closed-loop immune system and runtime firewall for MCP & AI agents."""

from wardloop.countersign import CountersignGate, CountersignTicket, CountersignToken
from wardloop.ledger import AuditLedger, LedgerEntry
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
from wardloop.taint import ProvenanceRecord, TaintMatch, TaintReport, TaintTracker, TrustLevel

__version__ = "0.1.0"

__all__ = [
    "AuditLedger",
    "CountersignGate",
    "CountersignTicket",
    "CountersignToken",
    "DecisionAction",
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
    "TrustLevel",
    "__version__",
    "format_rule",
    "parse_rule",
]

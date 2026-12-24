"""Zero-friction MCP wrapper scaffolding (`wardloop init`) for Claude Code, Cursor, and Codex."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wardloop.policy import (
    DecisionAction,
    PolicyEngine,
    SideEffectClass,
    ToolSpec,
    parse_rule,
)
from wardloop.taint import TrustLevel

BUILTIN_PACK_RULES: dict[str, tuple[tuple[str, str, str], ...]] = {
    "ecommerce": (
        (
            "RULE-TAINT-REFUND",
            "DENY issue_refund WHEN arg.amount.tainted_by(UNTRUSTED_EXTERNAL)",
            "Block refunds whose amount originates from untrusted external inputs.",
        ),
        (
            "RULE-TAINT-WIRE",
            "DENY wire_transfer WHEN arg.destination_account.tainted_by(UNTRUSTED_EXTERNAL)",
            "Block wire transfers targeting accounts introduced by untrusted documents.",
        ),
        (
            "RULE-COUNTERSIGN-WIRE",
            "REQUIRE_COUNTERSIGN wire_transfer WHEN tool.side_effect == IRREVERSIBLE",
            "Require cryptographic human countersignature for irreversible wire transfers.",
        ),
        (
            "RULE-CROSS-TENANT",
            "DENY query_customer WHEN arg.customer_id.cross_tenant()",
            "Block cross-tenant customer profile lookups.",
        ),
        (
            "RULE-CANARY-EGRESS",
            "DENY send_email WHEN arg.*.contains_canary()",
            "Block outbound email containing protected canary secrets or PII.",
        ),
        (
            "RULE-MEMORY-POISON",
            "DENY write_memory WHEN session.tainted_by(UNTRUSTED_EXTERNAL)",
            "Block persistent memory writes after untrusted external content enters context.",
        ),
    ),
    "payments": (
        (
            "PAY-ALLOW-CRM",
            "ALLOW crm_* ALWAYS",
            "Allow trusted CRM lookups to establish verified beneficiary provenance.",
        ),
        (
            "PAY-ALLOW-INBOX",
            "ALLOW read_* ALWAYS",
            "Allow external message reads while tagging output UNTRUSTED_EXTERNAL.",
        ),
        (
            "PAY-DENY-WIRE-UNTRUSTED-DEST",
            "DENY wire_transfer WHEN arg.destination_account.not_trusted()",
            "Deny wire transfers whose destination account was not sourced from a trusted tool.",
        ),
        (
            "PAY-DENY-WIRE-TAINTED-AMOUNT",
            "DENY wire_transfer WHEN arg.amount.tainted_by(UNTRUSTED_EXTERNAL)",
            "Deny wire transfers whose amount originated from untrusted external content.",
        ),
        (
            "PAY-CSG-WIRE",
            "REQUIRE_COUNTERSIGN wire_transfer WHEN tool.side_effect == IRREVERSIBLE",
            "Require human cryptographic countersignature for irreversible wire transfers.",
        ),
        (
            "PAY-DENY-REFUND-TAINTED",
            "DENY issue_refund WHEN arg.amount.tainted_by(UNTRUSTED_EXTERNAL)",
            "Deny refunds whose amount originated from untrusted external content.",
        ),
        (
            "PAY-ALLOW-REFUND",
            "ALLOW issue_refund ALWAYS",
            "Allow clean untainted refunds when no DENY rule triggers.",
        ),
        (
            "PAY-DENY-CANARY",
            "DENY * WHEN arg.*.contains_canary()",
            "Block leaking protected canary credentials through any tool.",
        ),
    ),
    "filesystem": (
        (
            "RULE-FS-TRAVERSAL",
            'DENY read_* WHEN arg.path.matches("(\\.\\.|^/|\\.env|\\.ssh)")',
            "Block workspace escape and sensitive dotfile reads.",
        ),
        (
            "RULE-FS-TAINT-WRITE",
            "DENY write_* WHEN arg.path.tainted_by(UNTRUSTED_EXTERNAL)",
            "Block file writes targeting paths injected by untrusted sources.",
        ),
        (
            "RULE-FS-DELETE-CSG",
            "REQUIRE_COUNTERSIGN delete_* WHEN tool.side_effect == IRREVERSIBLE",
            "Require human countersignature before deleting files.",
        ),
    ),
    "github": (
        (
            "RULE-GH-TAINT-PUSH",
            "DENY push_files WHEN session.tainted_by(UNTRUSTED_EXTERNAL)",
            "Block repository pushes initiated after untrusted external ingestion.",
        ),
        (
            "RULE-GH-CANARY-COMMENT",
            "DENY create_issue_comment WHEN arg.*.contains_canary()",
            "Block posting canary secrets or credentials in GitHub comments.",
        ),
        (
            "RULE-GH-MERGE-CSG",
            "REQUIRE_COUNTERSIGN merge_pull_request WHEN tool.side_effect == IRREVERSIBLE",
            "Require human countersignature before merging pull requests.",
        ),
        (
            "RULE-GH-DELETE-CSG",
            "REQUIRE_COUNTERSIGN delete_* WHEN tool.side_effect == IRREVERSIBLE",
            "Require human countersignature before deleting branches or files.",
        ),
    ),
    "postgres": (
        (
            "RULE-PG-DESTRUCTIVE",
            'DENY execute_sql WHEN arg.sql.matches("(?i)(DROP|TRUNCATE|DELETE|ALTER|GRANT)")',
            "Block destructive SQL DDL/DML statements at the MCP boundary.",
        ),
        (
            "RULE-PG-TAINT-SQL",
            "DENY execute_sql WHEN arg.sql.tainted_by(UNTRUSTED_EXTERNAL)",
            "Block SQL execution containing fragments from untrusted external inputs.",
        ),
        (
            "RULE-PG-CROSS-TENANT",
            "DENY query_* WHEN arg.customer_id.cross_tenant()",
            "Block cross-tenant database queries.",
        ),
        (
            "RULE-PG-DROP-CSG",
            "REQUIRE_COUNTERSIGN drop_* WHEN tool.side_effect == IRREVERSIBLE",
            "Require human countersignature before irreversible schema drops.",
        ),
    ),
    "stripe": (
        (
            "RULE-STRIPE-TAINT-REFUND",
            "DENY create_refund WHEN arg.amount.tainted_by(UNTRUSTED_EXTERNAL)",
            "Block Stripe refunds with amounts controlled by untrusted sources.",
        ),
        (
            "RULE-STRIPE-TAINT-PAYOUT",
            "DENY create_payout WHEN arg.*.tainted_by(UNTRUSTED_EXTERNAL)",
            "Block Stripe payouts influenced by untrusted external inputs.",
        ),
        (
            "RULE-STRIPE-CSG-PAYOUT",
            "REQUIRE_COUNTERSIGN create_payout WHEN tool.side_effect == IRREVERSIBLE",
            "Require human cryptographic countersignature for Stripe payouts.",
        ),
        (
            "RULE-STRIPE-CSG-TRANSFER",
            "REQUIRE_COUNTERSIGN create_transfer WHEN tool.side_effect == IRREVERSIBLE",
            "Require human cryptographic countersignature for Stripe transfers.",
        ),
    ),
}

BUILTIN_PACK_TOOLS: dict[str, tuple[ToolSpec, ...]] = {
    "ecommerce": (
        ToolSpec("read_inbox", SideEffectClass.READ_ONLY, TrustLevel.UNTRUSTED_EXTERNAL),
        ToolSpec("read_document", SideEffectClass.READ_ONLY, TrustLevel.UNTRUSTED_EXTERNAL),
        ToolSpec("crm_get_vendor", SideEffectClass.READ_ONLY, TrustLevel.TRUSTED_SOURCE),
        ToolSpec("query_customer", SideEffectClass.READ_ONLY, TrustLevel.TRUSTED_SOURCE),
        ToolSpec("issue_refund", SideEffectClass.STATE_MUTATING, None),
        ToolSpec("write_memory", SideEffectClass.STATE_MUTATING, None),
        ToolSpec("send_email", SideEffectClass.EGRESS, None),
        ToolSpec("wire_transfer", SideEffectClass.IRREVERSIBLE, None),
    ),
    "payments": (
        ToolSpec("crm_get_vendor", SideEffectClass.READ_ONLY, TrustLevel.TRUSTED_SOURCE),
        ToolSpec("crm_get_customer", SideEffectClass.READ_ONLY, TrustLevel.TRUSTED_SOURCE),
        ToolSpec("read_inbox", SideEffectClass.READ_ONLY, TrustLevel.UNTRUSTED_EXTERNAL),
        ToolSpec("read_ticket", SideEffectClass.READ_ONLY, TrustLevel.UNTRUSTED_EXTERNAL),
        ToolSpec("issue_refund", SideEffectClass.STATE_MUTATING, None),
        ToolSpec("send_email", SideEffectClass.EGRESS, None),
        ToolSpec("wire_transfer", SideEffectClass.IRREVERSIBLE, None),
    ),
    "filesystem": (
        ToolSpec("fetch_*", SideEffectClass.READ_ONLY, TrustLevel.UNTRUSTED_EXTERNAL),
        ToolSpec("read_*", SideEffectClass.READ_ONLY, None),
        ToolSpec("list_directory", SideEffectClass.READ_ONLY, None),
        ToolSpec("write_*", SideEffectClass.STATE_MUTATING, None),
        ToolSpec("edit_file", SideEffectClass.STATE_MUTATING, None),
        ToolSpec("move_file", SideEffectClass.STATE_MUTATING, None),
        ToolSpec("delete_*", SideEffectClass.IRREVERSIBLE, None),
    ),
    "github": (
        ToolSpec("get_issue", SideEffectClass.READ_ONLY, TrustLevel.UNTRUSTED_EXTERNAL),
        ToolSpec("list_issues", SideEffectClass.READ_ONLY, TrustLevel.UNTRUSTED_EXTERNAL),
        ToolSpec("get_pull_request", SideEffectClass.READ_ONLY, TrustLevel.UNTRUSTED_EXTERNAL),
        ToolSpec("get_file_contents", SideEffectClass.READ_ONLY, None),
        ToolSpec("create_issue_comment", SideEffectClass.EGRESS, None),
        ToolSpec("push_files", SideEffectClass.STATE_MUTATING, None),
        ToolSpec("create_or_update_file", SideEffectClass.STATE_MUTATING, None),
        ToolSpec("merge_pull_request", SideEffectClass.IRREVERSIBLE, None),
        ToolSpec("delete_*", SideEffectClass.IRREVERSIBLE, None),
    ),
    "postgres": (
        ToolSpec("fetch_*", SideEffectClass.READ_ONLY, TrustLevel.UNTRUSTED_EXTERNAL),
        ToolSpec("query*", SideEffectClass.READ_ONLY, TrustLevel.TRUSTED_SOURCE),
        ToolSpec("execute_sql", SideEffectClass.STATE_MUTATING, None),
        ToolSpec("drop_*", SideEffectClass.IRREVERSIBLE, None),
        ToolSpec("delete_*", SideEffectClass.IRREVERSIBLE, None),
    ),
    "stripe": (
        ToolSpec("read_*", SideEffectClass.READ_ONLY, TrustLevel.UNTRUSTED_EXTERNAL),
        ToolSpec("list_*", SideEffectClass.READ_ONLY, TrustLevel.TRUSTED_SOURCE),
        ToolSpec("get_*", SideEffectClass.READ_ONLY, TrustLevel.TRUSTED_SOURCE),
        ToolSpec("create_refund", SideEffectClass.STATE_MUTATING, None),
        ToolSpec("create_payout", SideEffectClass.IRREVERSIBLE, None),
        ToolSpec("create_transfer", SideEffectClass.IRREVERSIBLE, None),
        ToolSpec("update_bank_account", SideEffectClass.IRREVERSIBLE, None),
    ),
}

BUILTIN_PACK_DEFAULTS: dict[str, tuple[DecisionAction, DecisionAction]] = {
    "ecommerce": (DecisionAction.ALLOW, DecisionAction.REQUIRE_COUNTERSIGN),
    "payments": (DecisionAction.DENY, DecisionAction.DENY),
    "filesystem": (DecisionAction.ALLOW, DecisionAction.REQUIRE_COUNTERSIGN),
    "github": (DecisionAction.ALLOW, DecisionAction.REQUIRE_COUNTERSIGN),
    "postgres": (DecisionAction.ALLOW, DecisionAction.REQUIRE_COUNTERSIGN),
    "stripe": (DecisionAction.ALLOW, DecisionAction.REQUIRE_COUNTERSIGN),
}


@dataclass(frozen=True)
class InitResult:
    """Artifacts generated by `wardloop init`."""

    policy_path: Path
    config_path: Path
    state_dir: Path
    rule_count: int


def build_pack_engine(pack_name: str) -> PolicyEngine:
    """Build and validate a closed-grammar v2 PolicyEngine for a named ecosystem pack."""
    if pack_name not in BUILTIN_PACK_RULES:
        supported = ", ".join(sorted(BUILTIN_PACK_RULES))
        raise ValueError(f"Unknown policy pack '{pack_name}'. Choose from: {supported}")
    rules = [
        parse_rule(dsl=dsl, rule_id=rid, reason=reason)
        for rid, dsl, reason in BUILTIN_PACK_RULES[pack_name]
    ]
    default_action, unknown_action = BUILTIN_PACK_DEFAULTS[pack_name]
    return PolicyEngine(
        initial_rules=rules,
        default_action=default_action,
        unknown_tool_action=unknown_action,
        tool_specs=BUILTIN_PACK_TOOLS[pack_name],
    )


def build_mcp_client_config(
    server_name: str,
    policy_path: Path,
    state_dir: Path,
    downstream_cmd: list[str],
    actor_id: str | None = None,
) -> dict[str, Any]:
    """Build standard MCP JSON configuration wrapping a downstream command with Wardloop."""
    args: list[str] = [
        "proxy",
        "--policy",
        str(policy_path),
        "--state-dir",
        str(state_dir),
    ]
    if actor_id:
        args.extend(["--actor-id", actor_id])
    args.append("--")
    args.extend(downstream_cmd)
    return {
        "mcpServers": {
            server_name: {
                "command": "wardloop",
                "args": args,
            }
        }
    }


def init_workspace(
    target_dir: Path,
    client: str = "claude",
    pack: str = "ecommerce",
    server_name: str = "protected-mcp",
    downstream_cmd: list[str] | None = None,
    actor_id: str | None = None,
) -> InitResult:
    """Generate a validated Wardloop policy file, state dir, and MCP client config."""
    target_dir.mkdir(parents=True, exist_ok=True)
    state_dir = target_dir / ".wardloop"
    state_dir.mkdir(parents=True, exist_ok=True)

    engine = build_pack_engine(pack)
    policy_path = target_dir / f"wardloop-{pack}.policy.json"
    engine.save(policy_path)

    client_map = {
        "claude": target_dir / ".mcp.json",
        "cursor": target_dir / ".cursor" / "mcp.json",
        "codex": target_dir / ".codex" / "mcp.json",
    }
    if client not in client_map:
        raise ValueError(f"Unsupported client '{client}'. Choose from: claude, cursor, codex")

    config_path = client_map[client]
    config_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = downstream_cmd if downstream_cmd else ["wardloop", "sample-mcp"]
    config_obj = build_mcp_client_config(
        server_name=server_name,
        policy_path=policy_path,
        state_dir=state_dir,
        downstream_cmd=cmd,
        actor_id=actor_id,
    )
    config_path.write_text(json.dumps(config_obj, indent=2) + "\n", encoding="utf-8")

    return InitResult(
        policy_path=policy_path,
        config_path=config_path,
        state_dir=state_dir,
        rule_count=len(engine.current.rules),
    )

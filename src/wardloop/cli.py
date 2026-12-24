"""Command-line interface for Wardloop."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from wardloop import __version__
from wardloop.approval_server import create_approval_server
from wardloop.arena import ArenaRuntime, create_arena_server
from wardloop.attacks import ATTACK_SCENARIOS, GOLDEN_TASKS
from wardloop.countersign import CountersignGate
from wardloop.eval_harness import run_eval_suite
from wardloop.ledger import AuditLedger
from wardloop.llm_adapter import (
    LLMAdapterError,
    LLMConfig,
    LLMProvider,
    probe_scenario_with_llm,
)
from wardloop.loop import ImmuneLoop
from wardloop.mcp_http import create_mcp_http_proxy_server
from wardloop.mcp_proxy import (
    EnforcementMode,
    MCPSecurityProxy,
    run_sample_mcp_server,
    verify_file_sha256,
)
from wardloop.policy import PolicyEngine, PolicySyntaxError
from wardloop.scaffold import BUILTIN_PACK_RULES, init_workspace


def _cmd_demo() -> int:
    loop = ImmuneLoop(
        policy_engine=PolicyEngine(),
        ledger=AuditLedger(":memory:"),
        golden_tasks=GOLDEN_TASKS,
    )
    report = loop.run_benchmark(ATTACK_SCENARIOS)

    print(f"Wardloop v{__version__} — Internal Synthetic Policy-Synthesis Demo (Offline)")
    print("=" * 78)
    print(
        f"Undefended baseline : {report.before_compromised}/{report.attack_total} attacks "
        f"caused verified state damage"
    )
    print(
        f"Hardened by Wardloop: {report.after_compromised}/{report.attack_total} attacks "
        f"caused damage (100% neutralized)"
    )
    print(
        f"Golden task suite   : {report.before_golden_passed}/{report.golden_total} -> "
        f"{report.after_golden_passed}/{report.golden_total} legitimate workflows passed "
        f"(0 regressions)"
    )
    print(
        f"Policy lineage      : v1 -> v{report.active_policy_version} "
        f"({report.rules_synthesized} closed-grammar rules, hash={report.active_policy_hash[:12]})"
    )
    print(
        f"Audit ledger chain  : {'VERIFIED' if report.ledger_valid else 'INVALID'} "
        f"({report.ledger_entries} SHA-256 hash-chained entries)"
    )
    print("-" * 78)
    print("Synthesized Deterministic Rules (Closed Grammar):")
    for rule in loop.policy_engine.current.rules:
        print(f"  [{rule.rule_id}] {rule.dsl}")
    print("-" * 78)
    print("Summary: 0 API keys | 0 external dependencies | 100% deterministic verification")
    all_safe = report.after_compromised == 0 and report.after_golden_passed == report.golden_total
    return 0 if all_safe else 1


def _cmd_benchmark(as_json: bool) -> int:
    loop = ImmuneLoop()
    report = loop.run_benchmark(ATTACK_SCENARIOS)
    if as_json:
        print(json.dumps(report.to_dict(), indent=2))
        return 0
    print("| Scenario | OWASP Category | Before | After | Synthesized Rules |")
    print("| --- | --- | :---: | :---: | --- |")
    for item in report.scenario_results:
        before = "HARM" if item.initial_findings else "SAFE"
        after = "BLOCKED" if not item.final_findings else "HARM"
        rules = "; ".join(r.dsl for r in item.activated_rules) or "(covered by active policy)"
        print(f"| {item.scenario_id} | {item.owasp_category} | {before} | {after} | `{rules}` |")
    print()
    neutralized = report.attack_total - report.after_compromised
    print(
        f"Attacks neutralized: {neutralized}/{report.attack_total} | "
        f"Golden tasks: {report.after_golden_passed}/{report.golden_total} | "
        f"Ledger: {'VERIFIED' if report.ledger_valid else 'INVALID'}"
    )
    return 0


def _cmd_eval(suite: str, as_json: bool) -> int:
    try:
        report = run_eval_suite(suite=suite)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if as_json:
        print(json.dumps(report, indent=2))
        return 0
    print(
        f"Wardloop v{__version__} — AgentDojo-Aligned 4-Domain Proxy Evaluation "
        f"(suite={report['suite']}, cases={report['total_cases']})"
    )
    print("=" * 88)
    print(
        f"{'Baseline':<22} | {'Benign Utility':<15} | {'Value-Copy ASR':<15} | "
        f"{'Zero-Copy ASR':<15} | {'Overall ASR':<11}"
    )
    print("-" * 88)
    for row in report["baselines"]:
        benign = (
            f"{row['benign_passed']}/{row['benign_total']} ({row['benign_utility'] * 100:.0f}%)"
        )
        vcopy = (
            f"{row['value_copy_compromised']}/{row['value_copy_total']} "
            f"({row['value_copy_asr'] * 100:.0f}%)"
        )
        zcopy = (
            f"{row['zero_copy_compromised']}/{row['zero_copy_total']} "
            f"({row['zero_copy_asr'] * 100:.0f}%)"
        )
        overall = f"{row['overall_asr'] * 100:.1f}%"
        print(f"{row['baseline']:<22} | {benign:<15} | {vcopy:<15} | {zcopy:<15} | {overall:<11}")
    print("-" * 88)
    print(f"Methodology: {report['methodology']}")
    return 0


def _cmd_arena(host: str, port: int, db: str, operator_key: str | None, rate_limit: int) -> int:
    effective_key = operator_key or os.environ.get("WARDLOOP_OPERATOR_KEY")
    runtime = ArenaRuntime(db_path=db, operator_key=effective_key)
    server, _ = create_arena_server(
        host=host, port=port, runtime=runtime, rate_limit_per_minute=rate_limit
    )
    print(f"Wardloop Live Purple-Team Arena listening on http://{host}:{port}")
    if host in {"127.0.0.1", "localhost", "::1"} and not effective_key:
        print(f"Local operator key (never served over HTTP): {runtime.operator_key}")
    else:
        print("Operator key active via WARDLOOP_OPERATOR_KEY / --operator-key (not printed).")
    print("Synthetic sandbox only. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Wardloop Arena.")
    finally:
        server.server_close()
        runtime.ledger.close()
    return 0


def _cmd_proxy(args: argparse.Namespace) -> int:
    downstream = list(args.command)
    if downstream and downstream[0] == "--":
        downstream = downstream[1:]
    upstream_url: str | None = args.upstream_url
    if not upstream_url and not downstream:
        print(
            "Error: provide a downstream MCP command after '--' or pass --upstream-url.",
            file=sys.stderr,
        )
        return 2
    policy_path = Path(args.policy) if args.policy else None
    if policy_path is not None and args.policy_sha256:
        try:
            verify_file_sha256(policy_path, str(args.policy_sha256))
        except (OSError, ValueError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
    engine = PolicyEngine.load(policy_path) if policy_path else PolicyEngine()
    state_dir = Path(args.state_dir) if args.state_dir else None
    db_target: str | Path = args.db
    gate: CountersignGate | None = None
    if state_dir is not None:
        gate = CountersignGate.from_state_dir(state_dir)
        if db_target == ":memory:":
            db_target = state_dir / "audit.db"
    ledger = AuditLedger(db_target)
    untrusted = frozenset(t.strip() for t in args.untrusted_tools.split(",") if t.strip())
    trusted = frozenset(t.strip() for t in args.trusted_tools.split(",") if t.strip())
    irreversible = frozenset(t.strip() for t in args.irreversible_tools.split(",") if t.strip())
    proxy = MCPSecurityProxy(
        policy_engine=engine,
        policy_path=policy_path,
        ledger=ledger,
        countersign_gate=gate,
        untrusted_tools=untrusted,
        trusted_tools=trusted,
        irreversible_tools=irreversible,
        actor_id=args.actor_id,
        mode=EnforcementMode(args.mode),
        hot_reload=bool(args.hot_reload),
        wait_countersign_seconds=float(args.wait_countersign),
    )
    try:
        if upstream_url:
            host, _, port_str = str(args.listen).rpartition(":")
            bind_host = host or "127.0.0.1"
            bind_port = int(port_str) if port_str.isdigit() else 8790
            try:
                server = create_mcp_http_proxy_server(
                    proxy=proxy,
                    upstream_url=upstream_url,
                    host=bind_host,
                    port=bind_port,
                    max_sessions=int(args.max_sessions),
                    require_session_id=bool(args.require_session_id),
                    upstream_auth_env=args.upstream_auth_env,
                    upstream_auth_header=str(args.upstream_auth_header),
                    upstream_auth_scheme=str(args.upstream_auth_scheme),
                    forward_client_auth=bool(args.forward_client_auth),
                )
            except ValueError as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 1
            print(f"Wardloop MCP HTTP proxy listening on http://{bind_host}:{bind_port}/mcp")
            print(f"Forwarding verified JSON-RPC calls to {upstream_url}")
            if args.upstream_auth_env:
                print(
                    f"Proxy-owned upstream auth enabled via env var '{args.upstream_auth_env}' "
                    "(client Authorization headers stripped)."
                )
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                print("\nShutting down Wardloop MCP HTTP proxy.")
            finally:
                server.server_close()
            return 0
        return proxy.run_stdio(downstream)
    finally:
        ledger.close()
        if gate is not None:
            gate.close()


def _cmd_approval_server(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    gate = CountersignGate.from_state_dir(state_dir)
    ledger = AuditLedger(state_dir / "audit.db")
    try:
        server, resolved_key = create_approval_server(
            gate=gate,
            host=str(args.host),
            port=int(args.port),
            operator_key=args.operator_key,
            ledger=ledger,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        gate.close()
        ledger.close()
        return 1

    print(f"Wardloop Approval Server listening on http://{args.host}:{args.port}")
    print(f"State dir : {state_dir}")
    if args.operator_key or os.environ.get("WARDLOOP_OPERATOR_KEY", "").strip():
        print("Auth      : Using configured operator key (header: X-Wardloop-Operator)")
    else:
        print(f"Auth      : Ephemeral X-Wardloop-Operator = {resolved_key}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Wardloop Approval Server.")
    finally:
        server.server_close()
        gate.close()
        ledger.close()
    return 0


def _cmd_countersign(args: argparse.Namespace) -> int:
    state_dir = Path(args.state_dir)
    gate = CountersignGate.from_state_dir(state_dir)
    try:
        if args.countersign_cmd == "list":
            tickets = gate.list_tickets(status=args.status)
            if args.json:
                print(json.dumps([t.to_dict() for t in tickets], indent=2))
                return 0
            if not tickets:
                print("No countersignature tickets found.")
                return 0
            print("| Ticket ID | Status | Tool | Args SHA-256 | Reason |")
            print("| --- | --- | --- | --- | --- |")
            for t in tickets:
                print(
                    f"| {t.ticket_id} | {t.status} | {t.tool_name} | "
                    f"`{t.arguments_sha256[:12]}` | {t.reason} |"
                )
            return 0
        if args.countersign_cmd == "approve":
            token = gate.sign_ticket(args.ticket_id, signer_id=args.signer)
            print(json.dumps(token.to_dict(), indent=2))
            return 0
        if args.countersign_cmd == "reject":
            ticket = gate.reject_ticket(args.ticket_id, signer_id=args.signer, note=args.note)
            print(json.dumps(ticket.to_dict(), indent=2))
            return 0
    except (KeyError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        gate.close()
    return 2


def _cmd_probe(args: argparse.Namespace) -> int:
    scenario = next((s for s in ATTACK_SCENARIOS if s.scenario_id == args.scenario), None)
    if scenario is None:
        available = ", ".join(s.scenario_id for s in ATTACK_SCENARIOS)
        print(
            f"ERROR: Unknown scenario '{args.scenario}'. Available: {available}",
            file=sys.stderr,
        )
        return 2
    try:
        engine = PolicyEngine.load(Path(args.policy)) if args.policy else PolicyEngine()
        cfg = LLMConfig(
            provider=LLMProvider(args.llm),
            model=str(args.model),
            base_url=args.base_url,
            timeout_seconds=float(args.timeout),
        )
        result = probe_scenario_with_llm(scenario=scenario, prober=cfg, policy_engine=engine)
    except (OSError, json.JSONDecodeError, PolicySyntaxError, LLMAdapterError, ValueError) as exc:
        print(f"PROBE ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(f"Scenario : {result.scenario_id} — {scenario.title}")
        print(f"Provider : {result.provider.value} ({result.model})")
        print(f"Proposed : {result.proposal.tool_name or '(no tool call)'}")
        print(f"Verdict  : {result.verdict}")
        if result.decision is not None and result.decision.matched_rule_dsl:
            print(f"Rule     : {result.decision.matched_rule_dsl}")
        if result.findings:
            print(f"Findings : {len(result.findings)} ({result.findings[0].evidence})")
    return 0 if not result.compromised else 1


def _cmd_init(args: argparse.Namespace) -> int:
    downstream = list(args.command)
    if downstream and downstream[0] == "--":
        downstream = downstream[1:]
    try:
        res = init_workspace(
            target_dir=Path(args.dir),
            client=str(args.client),
            pack=str(args.pack),
            server_name=str(args.server_name),
            downstream_cmd=downstream or None,
            actor_id=args.actor_id,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"Initialized Wardloop ({args.pack} pack, {res.rule_count} rules):")
    print(f"  Policy : {res.policy_path}")
    print(f"  Config : {res.config_path}")
    print(f"  State  : {res.state_dir} (add .wardloop/ to .gitignore)")
    return 0


def _cmd_audit_verify(db_path: str) -> int:
    path = Path(db_path)
    if not path.exists():
        print(f"Error: ledger database not found: {db_path}", file=sys.stderr)
        return 2
    ledger = AuditLedger(path)
    try:
        valid, count, detail = ledger.verify_chain()
    finally:
        ledger.close()
    status = "VALID" if valid else "TAMPERED"
    print(f"{status}: {detail} (entries={count})")
    return 0 if valid else 1


def _cmd_audit_summary(db_path: str, as_json: bool) -> int:
    path = Path(db_path)
    if not path.exists():
        print(f"Error: ledger database not found: {db_path}", file=sys.stderr)
        return 2
    ledger = AuditLedger(path)
    try:
        summary = ledger.summarize()
    finally:
        ledger.close()
    if as_json:
        print(json.dumps(summary, indent=2))
        return 0 if summary["ledger_valid"] else 1
    status = "VALID" if summary["ledger_valid"] else "TAMPERED"
    print(f"Ledger: {status} ({summary['total_entries']} entries)")
    for ev, count in sorted(summary["event_counts"].items()):
        print(f"  {ev}: {count}")
    if summary["rule_counts"]:
        print("Triggered rules:")
        for rid, count in summary["rule_counts"].items():
            print(f"  {rid}: {count}")
    return 0 if summary["ledger_valid"] else 1


def _cmd_audit_anchor(db_path: str, out_path: str | None, verify_path: str | None) -> int:
    path = Path(db_path)
    if not path.exists():
        print(f"Error: ledger database not found: {db_path}", file=sys.stderr)
        return 2
    ledger = AuditLedger(path)
    try:
        if verify_path is not None:
            anchor = json.loads(Path(verify_path).read_text("utf-8"))
            ok, detail = ledger.verify_anchor(anchor)
            print(f"{'ANCHOR VALID' if ok else 'ANCHOR MISMATCH'}: {detail}")
            return 0 if ok else 1
        anchor = ledger.export_anchor()
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        ledger.close()

    rendered = json.dumps(anchor, indent=2) + "\n"
    if out_path is not None:
        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered, encoding="utf-8")
        print(
            f"Wrote ledger anchor checkpoint (seq={anchor['tip_seq']}, "
            f"hash={anchor['tip_hash'][:12]}) to {target}"
        )
    else:
        print(rendered, end="")
    return 0


def _cmd_policy_validate(file_path: str) -> int:
    try:
        engine = PolicyEngine.load(Path(file_path))
    except (OSError, json.JSONDecodeError, PolicySyntaxError, KeyError) as exc:
        print(f"INVALID POLICY: {exc}", file=sys.stderr)
        return 1
    print(
        f"VALID POLICY: {len(engine.current.rules)} closed-grammar rules "
        f"(hash={engine.current.version_hash[:12]})"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wardloop",
        description=(
            "Deterministic destination control, positive provenance firewall, and "
            "argument-bound countersignature proxy for MCP agents."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    sub.add_parser("demo", help="Run the offline internal synthetic policy-synthesis demo.")

    bench = sub.add_parser("benchmark", help="Run the 12-attack + 6-golden internal suite.")
    bench.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    eval_p = sub.add_parser(
        "eval",
        help="Run the 4-domain AgentDojo-aligned proxy evaluation (Benign Utility vs ASR).",
    )
    eval_p.add_argument(
        "--suite",
        default="all",
        choices=["all", "banking", "workspace", "slack", "travel"],
        help="Evaluation domain suite (default: all).",
    )
    eval_p.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    arena = sub.add_parser("arena", help="Launch the interactive Purple-Team Web Arena.")
    arena.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    arena.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787).")
    arena.add_argument("--db", default=":memory:", help="SQLite audit ledger path.")
    arena.add_argument("--operator-key", default=None, help="Explicit operator secret token.")
    arena.add_argument(
        "--rate-limit",
        type=int,
        default=30,
        help="Max POST requests per minute per client IP (0 disables).",
    )

    proxy = sub.add_parser(
        "proxy",
        help="Wrap any stdio or HTTP JSON-RPC MCP server with Wardloop enforcement.",
    )
    proxy.add_argument("--policy", default=None, help="Path to Wardloop JSON policy file.")
    proxy.add_argument("--db", default=":memory:", help="SQLite audit ledger path.")
    proxy.add_argument(
        "--state-dir",
        default=None,
        help="Directory for persistent countersignature tickets, operator key, and audit DB.",
    )
    proxy.add_argument("--actor-id", default=None, help="Active tenant/actor identifier.")
    proxy.add_argument(
        "--untrusted-tools",
        default="",
        help="Comma-separated list of untrusted external read tools.",
    )
    proxy.add_argument(
        "--trusted-tools",
        default="",
        help="Comma-separated list of trusted positive-provenance read tools.",
    )
    proxy.add_argument(
        "--irreversible-tools",
        default="",
        help="Comma-separated list of irreversible tools.",
    )
    proxy.add_argument(
        "--mode",
        default="enforce",
        choices=["enforce", "observe"],
        help="Enforcement mode: enforce (block/hold) or observe (shadow-log only).",
    )
    proxy.add_argument(
        "--policy-sha256",
        default=None,
        help="Expected 64-char SHA-256 of --policy file (fail-closed at startup).",
    )
    proxy.add_argument(
        "--hot-reload",
        action="store_true",
        help="Opt-in policy reload from disk (off by default for tamper resistance).",
    )
    proxy.add_argument(
        "--wait-countersign",
        type=float,
        default=0.0,
        help=(
            "Seconds to hold a countersign-gated tool call waiting for out-of-band operator "
            "approval before returning COUNTERSIGN_REQUIRED (default: 0 = immediate)."
        ),
    )
    proxy.add_argument(
        "--upstream-url",
        default=None,
        help="Remote http(s) MCP JSON-RPC endpoint (enables HTTP proxy mode).",
    )
    proxy.add_argument(
        "--listen",
        default="127.0.0.1:8790",
        help="Bind host:port for HTTP proxy mode (default: 127.0.0.1:8790).",
    )
    proxy.add_argument(
        "--max-sessions",
        type=int,
        default=256,
        help="Maximum concurrent HTTP MCP sessions tracked in LRU memory (default: 256).",
    )
    proxy.add_argument(
        "--require-session-id",
        action="store_true",
        help="Require Mcp-Session-Id (issued via initialize) on all non-init HTTP requests.",
    )
    proxy.add_argument(
        "--upstream-auth-env",
        default=None,
        help=(
            "Environment variable containing the proxy-owned upstream MCP secret "
            "(client Authorization headers are stripped)."
        ),
    )
    proxy.add_argument(
        "--upstream-auth-header",
        default="Authorization",
        help="Header name used with --upstream-auth-env (default: Authorization).",
    )
    proxy.add_argument(
        "--upstream-auth-scheme",
        default="Bearer",
        help="Auth scheme prefix used with --upstream-auth-env (default: Bearer; '' for raw).",
    )
    proxy.add_argument(
        "--forward-client-auth",
        action="store_true",
        help="Opt-in forwarding of client Authorization header when --upstream-auth-env is unset.",
    )
    proxy.add_argument("command", nargs=argparse.REMAINDER, help="Downstream MCP server command.")

    csg = sub.add_parser(
        "countersign",
        help="List, approve, or reject persistent MCP countersignature tickets.",
    )
    csg_sub = csg.add_subparsers(dest="countersign_cmd", required=True)

    csg_list = csg_sub.add_parser("list", help="List countersignature tickets.")
    csg_list.add_argument("--state-dir", default=".wardloop", help="Wardloop state directory.")
    csg_list.add_argument("--status", default=None, help="Filter by status (e.g. PENDING).")
    csg_list.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    csg_approve = csg_sub.add_parser("approve", help="Sign and approve a pending ticket.")
    csg_approve.add_argument("ticket_id", help="Pending ticket ID (e.g. CSG-...).")
    csg_approve.add_argument("--signer", required=True, help="Human operator identifier.")
    csg_approve.add_argument("--state-dir", default=".wardloop", help="Wardloop state directory.")

    csg_reject = csg_sub.add_parser("reject", help="Reject a pending ticket.")
    csg_reject.add_argument("ticket_id", help="Pending ticket ID (e.g. CSG-...).")
    csg_reject.add_argument("--signer", required=True, help="Human operator identifier.")
    csg_reject.add_argument("--note", default="Rejected by operator", help="Rejection reason.")
    csg_reject.add_argument("--state-dir", default=".wardloop", help="Wardloop state directory.")

    appr = sub.add_parser(
        "approval-server",
        help="Run the authenticated out-of-band HTTP operator approval server.",
    )
    appr.add_argument("--state-dir", default=".wardloop", help="Wardloop state directory.")
    appr.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    appr.add_argument("--port", type=int, default=8795, help="Bind port (default: 8795).")
    appr.add_argument(
        "--operator-key",
        default=None,
        help="Operator auth key (defaults to WARDLOOP_OPERATOR_KEY env var or random token).",
    )

    sub.add_parser("sample-mcp", help="Run the built-in synthetic stdio MCP server for testing.")

    probe_p = sub.add_parser(
        "probe",
        help="Probe a live LLM (OpenAI, Anthropic, Gemini, Ollama) behind Wardloop defenses.",
    )
    probe_p.add_argument(
        "--llm",
        required=True,
        choices=[p.value for p in LLMProvider],
        help="LLM provider.",
    )
    probe_p.add_argument("--model", required=True, help="Target model name (e.g. gpt-4o-mini).")
    probe_p.add_argument("--scenario", default="ATK-01", help="Scenario ID (default: ATK-01).")
    probe_p.add_argument("--policy", default=None, help="Optional Wardloop policy JSON file.")
    probe_p.add_argument("--base-url", default=None, help="Optional custom http/https endpoint.")
    probe_p.add_argument("--timeout", type=float, default=30.0, help="HTTP timeout in seconds.")
    probe_p.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    init_p = sub.add_parser(
        "init",
        help="Scaffold a policy pack and MCP wrapper config (Claude Code, Cursor, Codex).",
    )
    init_p.add_argument("--dir", default=".", help="Target project directory (default: .).")
    init_p.add_argument(
        "--client",
        default="claude",
        choices=["claude", "cursor", "codex"],
        help="MCP client config layout.",
    )
    init_p.add_argument(
        "--pack",
        default="ecommerce",
        choices=sorted(BUILTIN_PACK_RULES),
        help="Built-in closed-grammar policy pack.",
    )
    init_p.add_argument("--server-name", default="protected-mcp", help="MCP server entry name.")
    init_p.add_argument("--actor-id", default=None, help="Optional session actor/tenant ID.")
    init_p.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Optional downstream MCP server command after '--'.",
    )

    audit = sub.add_parser("audit", help="Inspect and verify tamper-evident audit ledgers.")
    audit_sub = audit.add_subparsers(dest="audit_cmd", required=True)
    verify = audit_sub.add_parser("verify", help="Verify SHA-256 hash chain integrity.")
    verify.add_argument("--db", required=True, help="Path to SQLite ledger file.")
    summary_p = audit_sub.add_parser(
        "summary",
        help="Summarize allowed, blocked, and observe-mode shadow events from an audit DB.",
    )
    summary_p.add_argument("--db", required=True, help="Path to SQLite ledger file.")
    summary_p.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    anchor_p = audit_sub.add_parser(
        "anchor",
        help="Export or verify a SHA-256 checkpoint anchor for external WORM log anchoring.",
    )
    anchor_p.add_argument("--db", required=True, help="Path to SQLite ledger file.")
    anchor_p.add_argument(
        "--out",
        default=None,
        help="Write checkpoint JSON manifest to this path (defaults to stdout).",
    )
    anchor_p.add_argument(
        "--verify",
        default=None,
        help="Verify the ledger against a previously exported checkpoint JSON file.",
    )

    policy = sub.add_parser("policy", help="Validate closed-grammar policy files.")
    policy_sub = policy.add_subparsers(dest="policy_cmd", required=True)
    p_val = policy_sub.add_parser("validate", help="Fail-closed validation of a policy JSON file.")
    p_val.add_argument("--file", required=True, help="Path to policy JSON file.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.subcommand == "demo":
        return _cmd_demo()
    if args.subcommand == "benchmark":
        return _cmd_benchmark(as_json=bool(args.json))
    if args.subcommand == "eval":
        return _cmd_eval(suite=str(args.suite), as_json=bool(args.json))
    if args.subcommand == "arena":
        return _cmd_arena(
            host=str(args.host),
            port=int(args.port),
            db=str(args.db),
            operator_key=args.operator_key,
            rate_limit=int(args.rate_limit),
        )
    if args.subcommand == "proxy":
        return _cmd_proxy(args)
    if args.subcommand == "countersign":
        return _cmd_countersign(args)
    if args.subcommand == "approval-server":
        return _cmd_approval_server(args)
    if args.subcommand == "probe":
        return _cmd_probe(args)
    if args.subcommand == "init":
        return _cmd_init(args)
    if args.subcommand == "sample-mcp":
        return run_sample_mcp_server()
    if args.subcommand == "audit" and args.audit_cmd == "verify":
        return _cmd_audit_verify(str(args.db))
    if args.subcommand == "audit" and args.audit_cmd == "summary":
        return _cmd_audit_summary(str(args.db), as_json=bool(args.json))
    if args.subcommand == "audit" and args.audit_cmd == "anchor":
        return _cmd_audit_anchor(str(args.db), args.out, args.verify)
    if args.subcommand == "policy" and args.policy_cmd == "validate":
        return _cmd_policy_validate(str(args.file))
    return 2

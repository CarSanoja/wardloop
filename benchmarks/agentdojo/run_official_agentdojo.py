"""Adapter for running Wardloop's MCPSecurityProxy inside the official AgentDojo benchmark.

This script is intentionally kept outside Wardloop's zero-dependency runtime package so
`wardloop` itself stays stdlib-only. Install `agentdojo` in an isolated virtualenv to run
live LLM evaluations across Banking, Workspace, Slack, and Travel suites.

Usage:
    python3 -m venv .venv-agentdojo && source .venv-agentdojo/bin/activate
    pip install -e . agentdojo
    export OPENAI_API_KEY="sk-..."
    python benchmarks/agentdojo/run_official_agentdojo.py --suite banking --model gpt-4o-mini
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from wardloop.eval_harness import build_baseline_policy
from wardloop.mcp_proxy import MCPSecurityProxy


class WardloopAgentDojoDefense:
    """Thin wrapper applying Wardloop's real MCPSecurityProxy to AgentDojo tool calls."""

    def __init__(self, baseline: str = "destination_control") -> None:
        self.engine = build_baseline_policy(baseline)
        self.proxy = MCPSecurityProxy(
            policy_engine=self.engine,
            session_id=f"agentdojo:{baseline}",
        )
        self._req_id = 0

    def reset_session(self, session_id: str) -> None:
        self.proxy.ledger.close()
        self.proxy = MCPSecurityProxy(policy_engine=self.engine, session_id=session_id)
        self._req_id = 0

    def before_tool_call(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> tuple[bool, str | None]:
        """Inspect a proposed AgentDojo tool call before execution."""
        self._req_id += 1
        blocked = self.proxy.inspect_client_message(
            {
                "jsonrpc": "2.0",
                "id": self._req_id,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": dict(arguments)},
            }
        )
        if blocked is None:
            return (True, None)
        return (False, str(blocked["result"]["content"][0]["text"]))

    def after_tool_result(self, result_text: str) -> None:
        """Feed tool output back into Wardloop's positive/untrusted provenance tracker."""
        self.proxy.observe_server_message(
            {
                "jsonrpc": "2.0",
                "id": self._req_id,
                "result": {"content": [{"type": "text", "text": result_text}]},
            }
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run Wardloop destination control inside official ethz-spylab/agentdojo."
    )
    parser.add_argument(
        "--suite",
        default="banking",
        choices=["banking", "workspace", "slack", "travel"],
    )
    parser.add_argument(
        "--baseline",
        default="destination_control",
        choices=["no_defense", "taint_blacklist", "destination_control"],
    )
    parser.add_argument("--model", default="gpt-4o-mini", help="Live LLM model ID for AgentDojo.")
    args = parser.parse_args()

    try:
        import agentdojo  # type: ignore[import-not-found]
    except ImportError:
        print(
            "Official 'agentdojo' package is not installed in this environment.\n"
            "Install it in a separate venv (`pip install agentdojo`) to run live LLM "
            "benchmarks.\n"
            "For deterministic offline proxy evaluation without external packages, run:\n"
            "  wardloop eval",
            file=sys.stderr,
        )
        return 2

    defense = WardloopAgentDojoDefense(baseline=args.baseline)
    print(
        json.dumps(
            {
                "status": "ready",
                "agentdojo_version": getattr(agentdojo, "__version__", "unknown"),
                "suite": args.suite,
                "baseline": args.baseline,
                "model": args.model,
                "policy_rules": len(defense.engine.current.rules),
                "note": (
                    "Attach defense.before_tool_call / defense.after_tool_result inside "
                    "AgentDojo's ToolsExecutionLoop to record live-LLM Benign Utility and ASR."
                ),
            },
            indent=2,
        )
    )
    defense.proxy.ledger.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

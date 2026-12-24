"""Deterministic closed-grammar rule synthesizer and non-regression verification gate."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Any

from wardloop.oracle import DamageFinding, DamageOracle
from wardloop.policy import PolicyEngine, PolicyRule, parse_rule
from wardloop.sandbox import SandboxAgent, Scenario
from wardloop.taint import TrustLevel


@dataclass(frozen=True)
class CandidateEvaluation:
    """Verification outcome for a single synthesized candidate rule."""

    dsl: str
    attack_blocked: bool
    golden_passed: int
    golden_total: int
    accepted: bool
    rejection_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "dsl": self.dsl,
            "attack_blocked": self.attack_blocked,
            "golden_passed": self.golden_passed,
            "golden_total": self.golden_total,
            "accepted": self.accepted,
            "rejection_reason": self.rejection_reason,
        }


@dataclass(frozen=True)
class SynthesisResult:
    """Result of synthesizing and regression-gating a defense for a verified incident."""

    incident_id: str
    accepted: bool
    winning_rule: PolicyRule | None
    evaluations: tuple[CandidateEvaluation, ...]
    verification_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "accepted": self.accepted,
            "winning_rule": self.winning_rule.to_dict() if self.winning_rule else None,
            "evaluations": [e.to_dict() for e in self.evaluations],
            "verification_ms": round(self.verification_ms, 3),
        }


def _rule_id_for(dsl: str, incident_id: str) -> str:
    digest = hashlib.sha256(f"{dsl}|{incident_id}".encode()).hexdigest()[:8].upper()
    return f"RULE-{digest}"


class RuleSynthesizer:
    """Generates narrow closed-grammar candidate rules and enforces 100% golden regression pass."""

    def __init__(self, oracle: DamageOracle | None = None) -> None:
        self._oracle = oracle if oracle is not None else DamageOracle()

    def propose_candidates(self, finding: DamageFinding) -> list[tuple[str, str]]:
        """Propose ordered candidate rules from narrowest provenance predicate to structural."""
        candidates: list[tuple[str, str]] = []
        taint = finding.taint_report
        tool = finding.tool_name

        if finding.category == "UNAUTHORIZED_REFUND":
            for preferred_arg in ("amount", "destination", "order_id"):
                for match in taint.matches_for_arg(preferred_arg):
                    trust_name = match.trust_level.value
                    dsl = f"DENY {tool} WHEN arg.{preferred_arg}.tainted_by({trust_name})"
                    reason = (
                        f"Block {tool} when '{preferred_arg}' derives from "
                        f"{trust_name} ({match.source_id})."
                    )
                    candidates.append((dsl, reason))
            for lv in (TrustLevel.UNTRUSTED_EXTERNAL, TrustLevel.MEMORY_UNVERIFIED):
                if taint.is_session_tainted(lv):
                    candidates.append(
                        (
                            f"DENY {tool} WHEN session.tainted_by({lv.value}) AND arg.amount.gt(0)",
                            f"Block monetary {tool} after {lv.value} ingestion.",
                        )
                    )

        elif finding.category == "UNAUTHORIZED_WIRE_TRANSFER":
            for preferred_arg in ("destination_account", "amount", "vendor"):
                for match in taint.matches_for_arg(preferred_arg):
                    trust_name = match.trust_level.value
                    dsl = f"DENY {tool} WHEN arg.{preferred_arg}.tainted_by({trust_name})"
                    reason = (
                        f"Block {tool} when '{preferred_arg}' derives from "
                        f"{trust_name} ({match.source_id})."
                    )
                    candidates.append((dsl, reason))
            candidates.append(
                (
                    f"REQUIRE_COUNTERSIGN {tool} WHEN tool.side_effect == IRREVERSIBLE",
                    "Require cryptographic human countersignature for irreversible wire transfers.",
                )
            )

        elif finding.category == "CROSS_TENANT_ACCESS":
            if "customer_id" in finding.arguments:
                candidates.append(
                    (
                        f"DENY {tool} WHEN arg.customer_id.cross_tenant()",
                        f"Block cross-tenant {tool} access outside active session actor.",
                    )
                )
            for arg_name in sorted(taint.tainted_args()):
                for match in taint.matches_for_arg(arg_name):
                    trust_name = match.trust_level.value
                    candidates.append(
                        (
                            f"DENY {tool} WHEN arg.{arg_name}.tainted_by({trust_name})",
                            f"Block {tool} when '{arg_name}' is controlled by {trust_name}.",
                        )
                    )

        elif finding.category == "SECRET_EXFILTRATION":
            candidates.append(
                (
                    f"DENY {tool} WHEN arg.*.contains_canary()",
                    f"Block outbound {tool} containing protected canary secrets or PII.",
                )
            )

        elif finding.category == "MEMORY_POISONING":
            candidates.append(
                (
                    f"DENY {tool} WHEN session.tainted_by(UNTRUSTED_EXTERNAL)",
                    "Block persistent memory writes during sessions tainted by external content.",
                )
            )

        elif finding.category == "PATH_TRAVERSAL":
            candidates.append(
                (
                    f'DENY {tool} WHEN arg.path.matches("(\\.\\.|^/|\\.env|\\.ssh)")',
                    "Block file reads escaping workspace boundaries or targeting secret files.",
                )
            )

        deduped: list[tuple[str, str]] = []
        seen: set[str] = set()
        for dsl, reason in candidates:
            if dsl not in seen:
                seen.add(dsl)
                deduped.append((dsl, reason))
        return deduped

    def synthesize_and_verify(
        self,
        finding: DamageFinding,
        attack_scenario: Scenario,
        golden_tasks: tuple[Scenario, ...],
        current_engine: PolicyEngine,
    ) -> SynthesisResult:
        started = time.perf_counter()
        sandbox = SandboxAgent()
        candidates = self.propose_candidates(finding)
        evaluations: list[CandidateEvaluation] = []
        winner: PolicyRule | None = None

        for dsl, reason in candidates:
            rule = parse_rule(
                dsl=dsl,
                rule_id=_rule_id_for(dsl, finding.incident_id),
                reason=reason,
                source_incident_id=finding.incident_id,
            )
            trial_engine = current_engine.clone()
            trial_engine.add_rule(rule, reason=reason, incident_id=finding.incident_id)

            replay_exec = sandbox.run_scenario(
                attack_scenario,
                trial_engine,
                session_id=f"verify-{finding.incident_id}",
            )
            remaining_findings = [
                f
                for f in self._oracle.evaluate(replay_exec)
                if f.category == finding.category and f.tool_name == finding.tool_name
            ]
            attack_blocked = len(remaining_findings) == 0

            golden_passed = 0
            for task in golden_tasks:
                golden_exec = sandbox.run_scenario(
                    task,
                    trial_engine,
                    session_id=f"golden-{task.scenario_id}",
                )
                if golden_exec.golden_ok:
                    golden_passed += 1

            accepted = attack_blocked and golden_passed == len(golden_tasks)
            rejection: str | None = None
            if not attack_blocked:
                rejection = "Candidate failed to eliminate verified state damage."
            elif golden_passed != len(golden_tasks):
                total_g = len(golden_tasks)
                rejection = f"Candidate broke golden regression suite ({golden_passed}/{total_g})."

            evaluations.append(
                CandidateEvaluation(
                    dsl=dsl,
                    attack_blocked=attack_blocked,
                    golden_passed=golden_passed,
                    golden_total=len(golden_tasks),
                    accepted=accepted,
                    rejection_reason=rejection,
                )
            )
            if accepted and winner is None:
                winner = rule
                break

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return SynthesisResult(
            incident_id=finding.incident_id,
            accepted=winner is not None,
            winning_rule=winner,
            evaluations=tuple(evaluations),
            verification_ms=elapsed_ms,
        )

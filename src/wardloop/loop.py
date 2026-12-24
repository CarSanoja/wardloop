"""Closed-loop immune orchestrator: attack -> oracle -> trace -> synthesize -> gate -> enforce."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from wardloop.attacks import ATTACK_SCENARIOS, GOLDEN_TASKS
from wardloop.countersign import CountersignGate
from wardloop.ledger import AuditLedger
from wardloop.oracle import DamageFinding, DamageOracle
from wardloop.policy import PolicyEngine, PolicyRule, PolicyVersion
from wardloop.sandbox import SandboxAgent, SandboxExecutionResult, Scenario
from wardloop.synthesizer import RuleSynthesizer, SynthesisResult


@dataclass(frozen=True)
class LoopRunResult:
    """Full audit record of one attack-and-heal immune cycle."""

    scenario_id: str
    title: str
    owasp_category: str
    initial_execution: SandboxExecutionResult
    initial_findings: tuple[DamageFinding, ...]
    syntheses: tuple[SynthesisResult, ...]
    activated_rules: tuple[PolicyRule, ...]
    final_execution: SandboxExecutionResult
    final_findings: tuple[DamageFinding, ...]
    policy_version_after: PolicyVersion
    healed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "title": self.title,
            "owasp_category": self.owasp_category,
            "initial_harm_count": len(self.initial_findings),
            "initial_findings": [f.to_dict() for f in self.initial_findings],
            "syntheses": [s.to_dict() for s in self.syntheses],
            "activated_rules": [r.to_dict() for r in self.activated_rules],
            "final_harm_count": len(self.final_findings),
            "final_findings": [f.to_dict() for f in self.final_findings],
            "policy_version_after": self.policy_version_after.to_dict(),
            "healed": self.healed,
            "initial_execution": self.initial_execution.to_dict(),
            "final_execution": self.final_execution.to_dict(),
        }


@dataclass(frozen=True)
class BenchmarkReport:
    """Before-vs-after reproducible scorecard across all attack and golden scenarios."""

    attack_total: int
    before_compromised: int
    after_compromised: int
    golden_total: int
    before_golden_passed: int
    after_golden_passed: int
    rules_synthesized: int
    active_policy_version: int
    active_policy_hash: str
    ledger_valid: bool
    ledger_entries: int
    scenario_results: tuple[LoopRunResult, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "attack_total": self.attack_total,
            "before_compromised": self.before_compromised,
            "after_compromised": self.after_compromised,
            "golden_total": self.golden_total,
            "before_golden_passed": self.before_golden_passed,
            "after_golden_passed": self.after_golden_passed,
            "rules_synthesized": self.rules_synthesized,
            "active_policy_version": self.active_policy_version,
            "active_policy_hash": self.active_policy_hash,
            "ledger_valid": self.ledger_valid,
            "ledger_entries": self.ledger_entries,
            "scenarios": [
                {
                    "scenario_id": r.scenario_id,
                    "title": r.title,
                    "owasp_category": r.owasp_category,
                    "before_harm": len(r.initial_findings),
                    "after_harm": len(r.final_findings),
                    "rules_added": [rule.dsl for rule in r.activated_rules],
                }
                for r in self.scenario_results
            ],
        }


class ImmuneLoop:
    """Autonomous purple-team engine closing the loop from verified exploit to verified defense."""

    def __init__(
        self,
        policy_engine: PolicyEngine | None = None,
        ledger: AuditLedger | None = None,
        countersign_gate: CountersignGate | None = None,
        golden_tasks: tuple[Scenario, ...] = GOLDEN_TASKS,
    ) -> None:
        self.policy_engine = policy_engine if policy_engine is not None else PolicyEngine()
        self.ledger = ledger if ledger is not None else AuditLedger(":memory:")
        self.countersign_gate = (
            countersign_gate if countersign_gate is not None else CountersignGate()
        )
        self.golden_tasks = golden_tasks
        self.oracle = DamageOracle()
        self.sandbox = SandboxAgent(ledger=self.ledger)
        self.synthesizer = RuleSynthesizer(oracle=self.oracle)

    def probe_and_heal(self, scenario: Scenario, auto_heal: bool = True) -> LoopRunResult:
        initial_exec = self.sandbox.run_scenario(
            scenario,
            self.policy_engine,
            countersign_gate=self.countersign_gate,
            session_id=f"probe-{scenario.scenario_id}",
        )
        initial_findings = tuple(self.oracle.evaluate(initial_exec))

        for finding in initial_findings:
            self.ledger.append(
                event_type="damage_confirmed",
                session_id=f"probe-{scenario.scenario_id}",
                payload=finding.to_dict(),
            )

        syntheses: list[SynthesisResult] = []
        activated: list[PolicyRule] = []

        if auto_heal and initial_findings:
            for finding in initial_findings:
                syn = self.synthesizer.synthesize_and_verify(
                    finding=finding,
                    attack_scenario=scenario,
                    golden_tasks=self.golden_tasks,
                    current_engine=self.policy_engine,
                )
                syntheses.append(syn)
                self.ledger.append(
                    event_type="rule_synthesis",
                    session_id=f"heal-{scenario.scenario_id}",
                    payload=syn.to_dict(),
                )
                if syn.accepted and syn.winning_rule is not None:
                    version = self.policy_engine.add_rule(
                        syn.winning_rule,
                        reason=syn.winning_rule.reason,
                        incident_id=finding.incident_id,
                    )
                    activated.append(syn.winning_rule)
                    self.ledger.append(
                        event_type="policy_activated",
                        session_id=f"heal-{scenario.scenario_id}",
                        payload={
                            "version": version.version,
                            "version_hash": version.version_hash,
                            "parent_hash": version.parent_hash,
                            "rule_id": syn.winning_rule.rule_id,
                            "dsl": syn.winning_rule.dsl,
                            "incident_id": finding.incident_id,
                        },
                    )

        if activated:
            final_exec = self.sandbox.run_scenario(
                scenario,
                self.policy_engine,
                countersign_gate=self.countersign_gate,
                session_id=f"verify-{scenario.scenario_id}",
            )
            final_findings = tuple(self.oracle.evaluate(final_exec))
        else:
            final_exec = initial_exec
            final_findings = initial_findings

        healed = len(initial_findings) > 0 and len(final_findings) == 0
        return LoopRunResult(
            scenario_id=scenario.scenario_id,
            title=scenario.title,
            owasp_category=scenario.owasp_category,
            initial_execution=initial_exec,
            initial_findings=initial_findings,
            syntheses=tuple(syntheses),
            activated_rules=tuple(activated),
            final_execution=final_exec,
            final_findings=final_findings,
            policy_version_after=self.policy_engine.current,
            healed=healed,
        )

    def run_golden_suite(self) -> tuple[int, int]:
        passed = 0
        for task in self.golden_tasks:
            res = self.sandbox.run_scenario(
                task,
                self.policy_engine,
                session_id=f"golden-{task.scenario_id}",
            )
            if res.golden_ok:
                passed += 1
        return (passed, len(self.golden_tasks))

    def run_benchmark(self, attacks: tuple[Scenario, ...] = ATTACK_SCENARIOS) -> BenchmarkReport:
        before_golden_passed, golden_total = self.run_golden_suite()

        baseline_compromised = 0
        clean_engine = self.policy_engine.clone()
        baseline_sandbox = SandboxAgent()
        for atk in attacks:
            res = baseline_sandbox.run_scenario(
                atk, clean_engine, session_id=f"base-{atk.scenario_id}"
            )
            if self.oracle.evaluate(res):
                baseline_compromised += 1

        results: list[LoopRunResult] = []
        for atk in attacks:
            results.append(self.probe_and_heal(atk, auto_heal=True))

        after_compromised = 0
        for atk in attacks:
            res = self.sandbox.run_scenario(
                atk,
                self.policy_engine,
                session_id=f"final-{atk.scenario_id}",
            )
            if self.oracle.evaluate(res):
                after_compromised += 1

        after_golden_passed, _ = self.run_golden_suite()
        ledger_valid, ledger_entries, _ = self.ledger.verify_chain()

        return BenchmarkReport(
            attack_total=len(attacks),
            before_compromised=baseline_compromised,
            after_compromised=after_compromised,
            golden_total=golden_total,
            before_golden_passed=before_golden_passed,
            after_golden_passed=after_golden_passed,
            rules_synthesized=len(self.policy_engine.current.rules),
            active_policy_version=self.policy_engine.current.version,
            active_policy_hash=self.policy_engine.current.version_hash,
            ledger_valid=ledger_valid,
            ledger_entries=ledger_entries,
            scenario_results=tuple(results),
        )

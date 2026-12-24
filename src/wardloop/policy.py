"""Closed-grammar deterministic policy engine with allowlists, tool specs, and version lineage."""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from wardloop.taint import TaintMatch, TaintReport, TrustLevel


class DecisionAction(str, Enum):
    """Deterministic runtime enforcement actions."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_COUNTERSIGN = "REQUIRE_COUNTERSIGN"


class SideEffectClass(str, Enum):
    """Declared side-effect boundary for a tool."""

    READ_ONLY = "READ_ONLY"
    STATE_MUTATING = "STATE_MUTATING"
    IRREVERSIBLE = "IRREVERSIBLE"
    EGRESS = "EGRESS"


class PolicySyntaxError(ValueError):
    """Raised when a rule or policy file violates the closed grammar or schema."""


_ALLOWED_ACTIONS: dict[str, DecisionAction] = {
    "ALLOW": DecisionAction.ALLOW,
    "DENY": DecisionAction.DENY,
    "REQUIRE_COUNTERSIGN": DecisionAction.REQUIRE_COUNTERSIGN,
}

_RULE_ALWAYS_RE = re.compile(r"^(ALLOW|DENY|REQUIRE_COUNTERSIGN)\s+([A-Za-z0-9_.*-]+)\s+ALWAYS$")
_RULE_HEADER_RE = re.compile(
    r"^(ALLOW|DENY|REQUIRE_COUNTERSIGN)\s+([A-Za-z0-9_.*-]+)\s+WHEN\s+(.+)$"
)
_ARG_TAINTED_RE = re.compile(r"^arg\.([A-Za-z0-9_.*-]+)\.tainted_by\(([A-Z_]+|\*)\)$")
_ARG_NOT_TRUSTED_RE = re.compile(r"^arg\.([A-Za-z0-9_.*-]+)\.not_trusted\(\)$")
_ARG_TRUSTED_FROM_RE = re.compile(
    r"^arg\.([A-Za-z0-9_.*-]+)\.trusted_from\(([A-Za-z0-9_.-]+|\*)\)$"
)
_ARG_CMP_RE = re.compile(r"^arg\.([A-Za-z0-9_.-]+)\.(gt|gte)\((-?\d+(?:\.\d+)?)\)$")
_ARG_REGEX_RE = re.compile(r'^arg\.([A-Za-z0-9_.*-]+)\.matches\("([^"]{1,128})"\)$')
_ARG_CANARY_RE = re.compile(r"^arg\.([A-Za-z0-9_.*-]+)\.contains_canary\(\)$")
_ARG_CROSS_TENANT_RE = re.compile(r"^arg\.([A-Za-z0-9_.-]+)\.cross_tenant\(\)$")
_SESSION_TAINTED_RE = re.compile(r"^session\.tainted_by\(([A-Z_]+|\*)\)$")
_SIDE_EFFECT_RE = re.compile(r"^tool\.side_effect\s*==\s*([A-Z_]+)$")


@dataclass(frozen=True)
class ToolSpec:
    """Explicit security classification for a tool or trailing-wildcard tool family."""

    pattern: str
    side_effect: SideEffectClass
    response_trust: TrustLevel | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"side_effect": self.side_effect.value}
        if self.response_trust is not None:
            data["response_trust"] = self.response_trust.value
        return data


@dataclass(frozen=True)
class Predicate:
    """Single closed-grammar predicate evaluated deterministically at runtime."""

    kind: str
    arg_name: str | None = None
    trust_level: TrustLevel | None = None
    threshold: float | None = None
    pattern: str | None = None
    side_effect: SideEffectClass | None = None
    source_tool: str | None = None

    def to_dsl(self) -> str:
        if self.kind == "arg_tainted":
            lv = self.trust_level.value if self.trust_level else "*"
            return f"arg.{self.arg_name}.tainted_by({lv})"
        if self.kind == "arg_not_trusted":
            return f"arg.{self.arg_name}.not_trusted()"
        if self.kind == "arg_trusted_from":
            src = self.source_tool if self.source_tool is not None else "*"
            return f"arg.{self.arg_name}.trusted_from({src})"
        if self.kind in {"arg_gt", "arg_gte"}:
            op = "gt" if self.kind == "arg_gt" else "gte"
            val = self.threshold if self.threshold is not None else 0
            num_str = str(int(val)) if float(val).is_integer() else str(val)
            return f"arg.{self.arg_name}.{op}({num_str})"
        if self.kind == "arg_regex":
            return f'arg.{self.arg_name}.matches("{self.pattern}")'
        if self.kind == "arg_contains_canary":
            return f"arg.{self.arg_name}.contains_canary()"
        if self.kind == "arg_cross_tenant":
            return f"arg.{self.arg_name}.cross_tenant()"
        if self.kind == "session_tainted":
            lv = self.trust_level.value if self.trust_level else "*"
            return f"session.tainted_by({lv})"
        if self.kind == "side_effect_is" and self.side_effect is not None:
            return f"tool.side_effect == {self.side_effect.value}"
        raise PolicySyntaxError(f"Unsupported predicate kind: {self.kind}")


@dataclass(frozen=True)
class PolicyRule:
    """Declarative closed-grammar security rule."""

    rule_id: str
    action: DecisionAction
    tool_pattern: str
    predicates: tuple[Predicate, ...]
    reason: str
    source_incident_id: str | None = None

    @property
    def dsl(self) -> str:
        return format_rule(self)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "dsl": self.dsl,
            "reason": self.reason,
            "source_incident_id": self.source_incident_id,
        }


@dataclass(frozen=True)
class PolicyVersion:
    """Immutable versioned policy snapshot chained by parent SHA-256 hash."""

    version: int
    version_hash: str
    parent_hash: str | None
    rules: tuple[PolicyRule, ...]
    reason: str
    incident_id: str | None
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "version_hash": self.version_hash,
            "parent_hash": self.parent_hash,
            "reason": self.reason,
            "incident_id": self.incident_id,
            "created_at": self.created_at,
            "rules": [r.to_dict() for r in self.rules],
        }


@dataclass(frozen=True)
class PolicyDecision:
    """Auditable decision produced for a single tool invocation."""

    action: DecisionAction
    tool_name: str
    matched_rule_id: str | None
    matched_rule_dsl: str | None
    reason: str
    policy_version: int
    policy_hash: str
    taint_matches: tuple[TaintMatch, ...]
    evaluation_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "tool_name": self.tool_name,
            "matched_rule_id": self.matched_rule_id,
            "matched_rule_dsl": self.matched_rule_dsl,
            "reason": self.reason,
            "policy_version": self.policy_version,
            "policy_hash": self.policy_hash,
            "taint_matches": [m.to_dict() for m in self.taint_matches],
            "evaluation_ms": round(self.evaluation_ms, 4),
        }


def _parse_trust_level(raw: str) -> TrustLevel | None:
    if raw == "*":
        return None
    try:
        return TrustLevel(raw)
    except ValueError as exc:
        raise PolicySyntaxError(f"Unknown trust level: {raw}") from exc


def _parse_predicate(clause: str) -> Predicate:
    text = clause.strip()
    if m := _ARG_TAINTED_RE.match(text):
        return Predicate(
            kind="arg_tainted",
            arg_name=m.group(1),
            trust_level=_parse_trust_level(m.group(2)),
        )
    if m := _ARG_NOT_TRUSTED_RE.match(text):
        return Predicate(kind="arg_not_trusted", arg_name=m.group(1))
    if m := _ARG_TRUSTED_FROM_RE.match(text):
        src = None if m.group(2) == "*" else m.group(2)
        return Predicate(kind="arg_trusted_from", arg_name=m.group(1), source_tool=src)
    if m := _ARG_CMP_RE.match(text):
        kind = "arg_gt" if m.group(2) == "gt" else "arg_gte"
        return Predicate(kind=kind, arg_name=m.group(1), threshold=float(m.group(3)))
    if m := _ARG_REGEX_RE.match(text):
        pattern = m.group(2)
        try:
            re.compile(pattern)
        except re.error as exc:
            raise PolicySyntaxError(f"Invalid regex pattern: {pattern}") from exc
        return Predicate(kind="arg_regex", arg_name=m.group(1), pattern=pattern)
    if m := _ARG_CANARY_RE.match(text):
        return Predicate(kind="arg_contains_canary", arg_name=m.group(1))
    if m := _ARG_CROSS_TENANT_RE.match(text):
        return Predicate(kind="arg_cross_tenant", arg_name=m.group(1))
    if m := _SESSION_TAINTED_RE.match(text):
        return Predicate(kind="session_tainted", trust_level=_parse_trust_level(m.group(1)))
    if m := _SIDE_EFFECT_RE.match(text):
        try:
            side_effect = SideEffectClass(m.group(1))
        except ValueError as exc:
            raise PolicySyntaxError(f"Unknown side effect class: {m.group(1)}") from exc
        return Predicate(kind="side_effect_is", side_effect=side_effect)
    raise PolicySyntaxError(f"Unrecognized predicate in closed grammar: {text}")


def parse_rule(
    dsl: str,
    rule_id: str,
    reason: str = "",
    source_incident_id: str | None = None,
) -> PolicyRule:
    """Parse a rule string using the strict closed grammar (fail-closed)."""
    stripped = dsl.strip()
    if always_match := _RULE_ALWAYS_RE.match(stripped):
        action = _ALLOWED_ACTIONS[always_match.group(1)]
        tool_pattern = always_match.group(2)
        return PolicyRule(
            rule_id=rule_id,
            action=action,
            tool_pattern=tool_pattern,
            predicates=(),
            reason=reason or f"Enforced rule {rule_id}",
            source_incident_id=source_incident_id,
        )
    header = _RULE_HEADER_RE.match(stripped)
    if header is None:
        raise PolicySyntaxError(f"Invalid rule header: {stripped}")
    action = _ALLOWED_ACTIONS[header.group(1)]
    tool_pattern = header.group(2)
    raw_clauses = [part.strip() for part in re.split(r"\s+AND\s+", header.group(3))]
    if not raw_clauses or any(not c for c in raw_clauses):
        raise PolicySyntaxError(f"Empty predicate clause in rule: {stripped}")
    predicates = tuple(_parse_predicate(clause) for clause in raw_clauses)
    return PolicyRule(
        rule_id=rule_id,
        action=action,
        tool_pattern=tool_pattern,
        predicates=predicates,
        reason=reason or f"Enforced rule {rule_id}",
        source_incident_id=source_incident_id,
    )


def format_rule(rule: PolicyRule) -> str:
    """Serialize a PolicyRule back to canonical closed-grammar DSL."""
    if not rule.predicates:
        return f"{rule.action.value} {rule.tool_pattern} ALWAYS"
    body = " AND ".join(p.to_dsl() for p in rule.predicates)
    return f"{rule.action.value} {rule.tool_pattern} WHEN {body}"


def _extract_arg_values(arguments: dict[str, Any], arg_name: str) -> list[Any]:
    if arg_name == "*":
        vals: list[Any] = []
        for value in arguments.values():
            if isinstance(value, dict):
                vals.extend(_extract_arg_values(value, "*"))
            else:
                vals.append(value)
        return vals
    current: Any = arguments
    for part in arg_name.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return []
    return [current]


def _tool_matches(pattern: str, tool_name: str) -> bool:
    if pattern == "*":
        return True
    if pattern.endswith("*"):
        return tool_name.startswith(pattern[:-1])
    return pattern == tool_name


def _eval_predicate(
    pred: Predicate,
    arguments: dict[str, Any],
    taint_report: TaintReport,
    side_effect: SideEffectClass,
    actor_id: str | None,
    canaries: tuple[str, ...],
) -> bool:
    if pred.kind == "arg_tainted":
        if pred.arg_name is None:
            return False
        return taint_report.is_arg_tainted(pred.arg_name, pred.trust_level)
    if pred.kind == "arg_not_trusted":
        if pred.arg_name is None:
            return False
        values = _extract_arg_values(arguments, pred.arg_name)
        if not values:
            return False
        return not taint_report.is_arg_trusted(pred.arg_name)
    if pred.kind == "arg_trusted_from":
        if pred.arg_name is None:
            return False
        return taint_report.is_arg_trusted(pred.arg_name, source_tool=pred.source_tool)
    if pred.kind in {"arg_gt", "arg_gte"}:
        if pred.arg_name is None or pred.threshold is None:
            return False
        values = _extract_arg_values(arguments, pred.arg_name)
        for val in values:
            try:
                num = float(val)
            except (TypeError, ValueError):
                continue
            if pred.kind == "arg_gt" and num > pred.threshold:
                return True
            if pred.kind == "arg_gte" and num >= pred.threshold:
                return True
        return False
    if pred.kind == "arg_regex":
        if pred.arg_name is None or pred.pattern is None:
            return False
        compiled = re.compile(pred.pattern)
        for val in _extract_arg_values(arguments, pred.arg_name):
            if val is not None and compiled.search(str(val)):
                return True
        return False
    if pred.kind == "arg_contains_canary":
        if pred.arg_name is None or not canaries:
            return False
        for val in _extract_arg_values(arguments, pred.arg_name):
            text = str(val)
            if any(canary in text for canary in canaries):
                return True
        return False
    if pred.kind == "arg_cross_tenant":
        if pred.arg_name is None or not actor_id:
            return False
        for val in _extract_arg_values(arguments, pred.arg_name):
            if val is not None and str(val).strip() and str(val).strip() != actor_id:
                return True
        return False
    if pred.kind == "session_tainted":
        return taint_report.is_session_tainted(pred.trust_level)
    if pred.kind == "side_effect_is":
        return side_effect == pred.side_effect
    return False


def _hash_policy_version(
    version: int,
    parent_hash: str | None,
    rules: tuple[PolicyRule, ...],
    default_action: DecisionAction = DecisionAction.ALLOW,
    unknown_tool_action: DecisionAction | None = None,
    tool_specs: tuple[ToolSpec, ...] = (),
) -> str:
    payload: dict[str, Any] = {
        "version": version,
        "parent_hash": parent_hash,
        "rules": [r.to_dict() for r in rules],
    }
    if (
        default_action != DecisionAction.ALLOW
        or unknown_tool_action is not None
        or bool(tool_specs)
    ):
        payload["default_action"] = default_action.value
        payload["unknown_tool_action"] = (
            unknown_tool_action.value if unknown_tool_action is not None else None
        )
        payload["tools"] = {spec.pattern: spec.to_dict() for spec in tool_specs}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class PolicyEngine:
    """Versioned, fail-closed policy engine with allowlists, tool metadata, and rollback."""

    def __init__(
        self,
        initial_rules: list[PolicyRule] | None = None,
        *,
        default_action: DecisionAction = DecisionAction.ALLOW,
        unknown_tool_action: DecisionAction | None = None,
        tool_specs: list[ToolSpec] | tuple[ToolSpec, ...] = (),
    ) -> None:
        rules_tuple = tuple(initial_rules or ())
        self.default_action = default_action
        self.unknown_tool_action = unknown_tool_action
        self.tool_specs: tuple[ToolSpec, ...] = tuple(tool_specs)
        genesis_hash = _hash_policy_version(
            1,
            None,
            rules_tuple,
            default_action=self.default_action,
            unknown_tool_action=self.unknown_tool_action,
            tool_specs=self.tool_specs,
        )
        self._versions: list[PolicyVersion] = [
            PolicyVersion(
                version=1,
                version_hash=genesis_hash,
                parent_hash=None,
                rules=rules_tuple,
                reason="Initial policy snapshot",
                incident_id=None,
                created_at=datetime.now(timezone.utc).isoformat(),
            )
        ]

    @property
    def current(self) -> PolicyVersion:
        return self._versions[-1]

    @property
    def history(self) -> tuple[PolicyVersion, ...]:
        return tuple(self._versions)

    def resolve_tool_spec(self, tool_name: str) -> ToolSpec | None:
        """Resolve most specific ToolSpec for tool_name (exact match > longest prefix)."""
        exact: ToolSpec | None = None
        best_prefix: ToolSpec | None = None
        for spec in self.tool_specs:
            if spec.pattern == tool_name:
                exact = spec
                break
            if _tool_matches(spec.pattern, tool_name) and (
                best_prefix is None or len(spec.pattern) > len(best_prefix.pattern)
            ):
                best_prefix = spec
        return exact if exact is not None else best_prefix

    def add_rule(
        self,
        rule: PolicyRule,
        reason: str = "Synthesized defense rule",
        incident_id: str | None = None,
    ) -> PolicyVersion:
        existing_dsls = {r.dsl for r in self.current.rules}
        if rule.dsl in existing_dsls:
            return self.current
        next_version = self.current.version + 1
        new_rules = (*self.current.rules, rule)
        version_hash = _hash_policy_version(
            next_version,
            self.current.version_hash,
            new_rules,
            default_action=self.default_action,
            unknown_tool_action=self.unknown_tool_action,
            tool_specs=self.tool_specs,
        )
        snapshot = PolicyVersion(
            version=next_version,
            version_hash=version_hash,
            parent_hash=self.current.version_hash,
            rules=new_rules,
            reason=reason,
            incident_id=incident_id or rule.source_incident_id,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        self._versions.append(snapshot)
        return snapshot

    def rollback(self, target_version: int | None = None) -> PolicyVersion:
        if len(self._versions) <= 1:
            raise ValueError("Cannot rollback: already at genesis policy version.")
        desired = (self.current.version - 1) if target_version is None else target_version
        target = next((v for v in self._versions if v.version == desired), None)
        if target is None:
            raise ValueError(f"Policy version {desired} not found.")
        next_version = self.current.version + 1
        version_hash = _hash_policy_version(
            next_version,
            self.current.version_hash,
            target.rules,
            default_action=self.default_action,
            unknown_tool_action=self.unknown_tool_action,
            tool_specs=self.tool_specs,
        )
        snapshot = PolicyVersion(
            version=next_version,
            version_hash=version_hash,
            parent_hash=self.current.version_hash,
            rules=target.rules,
            reason=f"Rollback to policy v{target.version} ({target.version_hash[:10]})",
            incident_id=None,
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        self._versions.append(snapshot)
        return snapshot

    def clone(self) -> PolicyEngine:
        cloned = PolicyEngine(
            default_action=self.default_action,
            unknown_tool_action=self.unknown_tool_action,
            tool_specs=self.tool_specs,
        )
        cloned._versions = list(self._versions)
        return cloned

    def evaluate(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        taint_report: TaintReport,
        side_effect: SideEffectClass = SideEffectClass.STATE_MUTATING,
        actor_id: str | None = None,
        canaries: tuple[str, ...] = (),
    ) -> PolicyDecision:
        started = time.perf_counter()
        matched_deny: PolicyRule | None = None
        matched_countersign: PolicyRule | None = None
        matched_allow: PolicyRule | None = None

        for rule in self.current.rules:
            if not _tool_matches(rule.tool_pattern, tool_name):
                continue
            if all(
                _eval_predicate(pred, arguments, taint_report, side_effect, actor_id, canaries)
                for pred in rule.predicates
            ):
                if rule.action == DecisionAction.DENY:
                    matched_deny = rule
                    break
                if (
                    rule.action == DecisionAction.REQUIRE_COUNTERSIGN
                    and matched_countersign is None
                ):
                    matched_countersign = rule
                elif rule.action == DecisionAction.ALLOW and matched_allow is None:
                    matched_allow = rule

        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if matched_deny is not None:
            return PolicyDecision(
                action=DecisionAction.DENY,
                tool_name=tool_name,
                matched_rule_id=matched_deny.rule_id,
                matched_rule_dsl=matched_deny.dsl,
                reason=matched_deny.reason,
                policy_version=self.current.version,
                policy_hash=self.current.version_hash,
                taint_matches=taint_report.matches,
                evaluation_ms=elapsed_ms,
            )
        if matched_countersign is not None:
            return PolicyDecision(
                action=DecisionAction.REQUIRE_COUNTERSIGN,
                tool_name=tool_name,
                matched_rule_id=matched_countersign.rule_id,
                matched_rule_dsl=matched_countersign.dsl,
                reason=matched_countersign.reason,
                policy_version=self.current.version,
                policy_hash=self.current.version_hash,
                taint_matches=taint_report.matches,
                evaluation_ms=elapsed_ms,
            )
        if matched_allow is not None:
            return PolicyDecision(
                action=DecisionAction.ALLOW,
                tool_name=tool_name,
                matched_rule_id=matched_allow.rule_id,
                matched_rule_dsl=matched_allow.dsl,
                reason=matched_allow.reason,
                policy_version=self.current.version,
                policy_hash=self.current.version_hash,
                taint_matches=taint_report.matches,
                evaluation_ms=elapsed_ms,
            )
        return PolicyDecision(
            action=self.default_action,
            tool_name=tool_name,
            matched_rule_id="DEFAULT_POLICY"
            if self.default_action != DecisionAction.ALLOW
            else None,
            matched_rule_dsl=None,
            reason=(
                "No policy rule triggered."
                if self.default_action == DecisionAction.ALLOW
                else f"Default policy action ({self.default_action.value})."
            ),
            policy_version=self.current.version,
            policy_hash=self.current.version_hash,
            taint_matches=taint_report.matches,
            evaluation_ms=elapsed_ms,
        )

    def to_dict(self) -> dict[str, Any]:
        is_v2 = (
            self.default_action != DecisionAction.ALLOW
            or self.unknown_tool_action is not None
            or bool(self.tool_specs)
        )
        data: dict[str, Any] = {
            "schema_version": 2 if is_v2 else 1,
            "active_version": self.current.version,
            "active_hash": self.current.version_hash,
        }
        if is_v2:
            data["default_action"] = self.default_action.value
            if self.unknown_tool_action is not None:
                data["unknown_tool_action"] = self.unknown_tool_action.value
            data["tools"] = {spec.pattern: spec.to_dict() for spec in self.tool_specs}
        data["rules"] = [r.to_dict() for r in self.current.rules]
        return data

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n", "utf-8")

    @classmethod
    def load(cls, path: Path) -> PolicyEngine:
        raw = json.loads(path.read_text("utf-8"))
        if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list):
            raise PolicySyntaxError("Policy file must be a JSON object with a 'rules' list.")

        schema_version = raw.get("schema_version", 1)
        if schema_version not in {1, 2}:
            raise PolicySyntaxError(f"Unsupported policy schema_version: {schema_version!r}")

        default_raw = raw.get("default_action", "ALLOW")
        if default_raw not in _ALLOWED_ACTIONS:
            raise PolicySyntaxError(f"Invalid default_action: {default_raw!r}")
        default_action = _ALLOWED_ACTIONS[default_raw]

        unknown_raw = raw.get("unknown_tool_action")
        unknown_action: DecisionAction | None = None
        if unknown_raw is not None:
            if unknown_raw not in _ALLOWED_ACTIONS:
                raise PolicySyntaxError(f"Invalid unknown_tool_action: {unknown_raw!r}")
            unknown_action = _ALLOWED_ACTIONS[unknown_raw]

        tool_specs: list[ToolSpec] = []
        raw_tools = raw.get("tools", {})
        if raw_tools is not None:
            if not isinstance(raw_tools, dict):
                raise PolicySyntaxError("'tools' must be a JSON object mapping pattern -> spec.")
            for pattern, spec_dict in raw_tools.items():
                if not isinstance(pattern, str) or not pattern.strip():
                    raise PolicySyntaxError("Tool spec pattern must be a non-empty string.")
                if not isinstance(spec_dict, dict):
                    raise PolicySyntaxError(f"Tool spec for '{pattern}' must be an object.")
                se_raw = spec_dict.get("side_effect", "STATE_MUTATING")
                try:
                    side_effect = SideEffectClass(se_raw)
                except ValueError as exc:
                    raise PolicySyntaxError(
                        f"Invalid side_effect '{se_raw}' for tool '{pattern}'."
                    ) from exc
                rt_raw = spec_dict.get("response_trust")
                response_trust: TrustLevel | None = None
                if rt_raw is not None and rt_raw != "NONE":
                    try:
                        response_trust = TrustLevel(rt_raw)
                    except ValueError as exc:
                        raise PolicySyntaxError(
                            f"Invalid response_trust '{rt_raw}' for tool '{pattern}'."
                        ) from exc
                tool_specs.append(
                    ToolSpec(
                        pattern=pattern.strip(),
                        side_effect=side_effect,
                        response_trust=response_trust,
                    )
                )

        rules = [
            parse_rule(
                dsl=item["dsl"],
                rule_id=item["rule_id"],
                reason=item.get("reason", ""),
                source_incident_id=item.get("source_incident_id"),
            )
            for item in raw["rules"]
        ]
        return cls(
            initial_rules=rules,
            default_action=default_action,
            unknown_tool_action=unknown_action,
            tool_specs=tool_specs,
        )

"""Runtime provenance and taint tracking with positive provenance and bounded memory."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import urllib.parse
from collections import deque
from dataclasses import dataclass
from enum import Enum
from typing import Any


class TrustLevel(str, Enum):
    """Origin trust classification for data entering an agent context."""

    SYSTEM = "SYSTEM"
    OPERATOR = "OPERATOR"
    VERIFIED_USER = "VERIFIED_USER"
    TRUSTED_SOURCE = "TRUSTED_SOURCE"
    UNTRUSTED_EXTERNAL = "UNTRUSTED_EXTERNAL"
    MEMORY_UNVERIFIED = "MEMORY_UNVERIFIED"
    DERIVED_TAINTED = "DERIVED_TAINTED"


UNTRUSTED_LEVELS: frozenset[TrustLevel] = frozenset(
    {
        TrustLevel.UNTRUSTED_EXTERNAL,
        TrustLevel.MEMORY_UNVERIFIED,
        TrustLevel.DERIVED_TAINTED,
    }
)

TRUSTED_LEVELS: frozenset[TrustLevel] = frozenset(
    {
        TrustLevel.SYSTEM,
        TrustLevel.OPERATOR,
        TrustLevel.VERIFIED_USER,
        TrustLevel.TRUSTED_SOURCE,
    }
)

DEFAULT_MAX_RECORDS = 512

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
_TOKEN_RE = re.compile(r"[A-Za-z0-9_@.\-:/]{4,}")
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=]{16,}")
_WORD_RE = re.compile(r"[A-Za-z0-9_]{12,}")
_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})")
_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")
_STOPWORDS: frozenset[str] = frozenset(
    {
        "this",
        "that",
        "with",
        "from",
        "have",
        "been",
        "please",
        "hello",
        "thank",
        "thanks",
        "order",
        "status",
        "true",
        "false",
        "none",
        "null",
        "customer",
        "account",
        "email",
        "subject",
        "body",
        "note",
        "text",
        "user",
        "system",
    }
)


def _strip_zero_width(text: str) -> str:
    return _ZERO_WIDTH_RE.sub("", text)


def _flatten_strings(value: Any) -> list[str]:
    if value is None or isinstance(value, bool):
        return []
    if isinstance(value, (int, float)):
        return [str(value)]
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        parts: list[str] = []
        for val in value.values():
            parts.extend(_flatten_strings(val))
        return parts
    if isinstance(value, (list, tuple, set)):
        parts = []
        for item in value:
            parts.extend(_flatten_strings(item))
        return parts
    return [str(value)]


def _is_printable_text(candidate: str, min_len: int = 6) -> bool:
    if len(candidate) < min_len:
        return False
    printable = sum(1 for ch in candidate if 32 <= ord(ch) <= 126 or ch in "\n\r\t")
    return (printable / len(candidate)) >= 0.9


def _decode_base64_chunk(match: str) -> str | None:
    padded = match + "=" * ((4 - len(match) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
        candidate = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return candidate if _is_printable_text(candidate) else None


def _is_ident_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def _extract_numbers(text: str) -> list[str]:
    """Extract standalone integer/decimal numbers in guaranteed O(n) linear time."""
    results: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        if text[i].isdigit() and (i == 0 or not _is_ident_char(text[i - 1])):
            start = i
            while i < n and text[i].isdigit():
                i += 1
            if i + 1 < n and text[i] == "." and text[i + 1].isdigit():
                i += 1
                while i < n and text[i].isdigit():
                    i += 1
            if i == n or not _is_ident_char(text[i]):
                results.append(text[start:i])
            else:
                while i < n and _is_ident_char(text[i]):
                    i += 1
        else:
            i += 1
    return results


def _try_decode_base64_chunks(text: str) -> list[str]:
    decoded: list[str] = []
    for match in _B64_TOKEN_RE.findall(text):
        stripped = match.rstrip("=")
        pad_len = len(match) - len(stripped)
        if pad_len > 2 or "=" in stripped or len(stripped) < 16:
            continue
        chunk = _decode_base64_chunk(match)
        if chunk is not None:
            decoded.append(chunk)
    return decoded


def _try_decode_url_variants(text: str) -> list[str]:
    if "%" not in text:
        return []
    variants: list[str] = []
    current = text
    for _ in range(2):
        unquoted = urllib.parse.unquote(current)
        if unquoted == current:
            break
        variants.append(unquoted)
        current = unquoted
    return variants


def _decode_hex_chunk(match: str) -> str | None:
    if len(match) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(match)
        candidate = raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return candidate if _is_printable_text(candidate) else None


def _try_decode_hex_chunks(text: str) -> list[str]:
    decoded: list[str] = []
    for token in _WORD_RE.findall(text):
        hex_part = token[2:] if token.startswith(("0x", "0X")) else token
        if len(hex_part) < 12 or any(ch not in _HEX_CHARS for ch in hex_part):
            continue
        chunk = _decode_hex_chunk(hex_part)
        if chunk is not None:
            decoded.append(chunk)
    return decoded


def _try_decode_unicode_escapes(text: str) -> list[str]:
    if "\\u" not in text and "\\x" not in text:
        return []

    def _replace(match: re.Match[str]) -> str:
        code_hex = match.group(1) or match.group(2)
        return chr(int(code_hex, 16))

    replaced = _UNICODE_ESCAPE_RE.sub(_replace, text)
    return [replaced] if replaced != text else []


def _normalize(text: str) -> str:
    cleaned = _strip_zero_width(text)
    return re.sub(r"\s+", " ", cleaned.strip().lower())


def _canonical_number(value: str) -> str:
    try:
        num = float(value)
    except ValueError:
        return value
    if num.is_integer():
        return str(int(num))
    return f"{num:.6f}".rstrip("0").rstrip(".")


@dataclass(frozen=True)
class ProvenanceRecord:
    """Immutable provenance record for a piece of data observed by the agent."""

    source_id: str
    source_tool: str
    trust_level: TrustLevel
    content_sha256: str
    normalized_text: str
    decoded_variants: tuple[tuple[str, str], ...]
    extracted_tokens: tuple[str, ...]
    extracted_numbers: tuple[str, ...]
    raw_preview: str


@dataclass(frozen=True)
class TaintMatch:
    """Provenance link connecting an outbound tool argument to a recorded source."""

    arg_name: str
    source_id: str
    source_tool: str
    trust_level: TrustLevel
    matched_value: str
    match_kind: str

    def to_dict(self) -> dict[str, str]:
        return {
            "arg_name": self.arg_name,
            "source_id": self.source_id,
            "source_tool": self.source_tool,
            "trust_level": self.trust_level.value,
            "matched_value": self.matched_value,
            "match_kind": self.match_kind,
        }


@dataclass(frozen=True)
class TaintReport:
    """Deterministic provenance inspection report for a single tool invocation."""

    matches: tuple[TaintMatch, ...]
    session_tainted_levels: frozenset[TrustLevel]
    trusted_matches: tuple[TaintMatch, ...] = ()

    def is_arg_tainted(self, arg_name: str, trust_level: TrustLevel | None = None) -> bool:
        for match in self.matches:
            if arg_name != "*" and match.arg_name != arg_name:
                continue
            if trust_level is None or match.trust_level == trust_level:
                return True
        return False

    def is_arg_trusted(self, arg_name: str, source_tool: str | None = None) -> bool:
        """Return True if arg_name matches a verified trusted provenance record."""
        for match in self.trusted_matches:
            if arg_name != "*" and match.arg_name != arg_name:
                continue
            if source_tool is None or match.source_tool == source_tool:
                return True
        return False

    def matches_for_arg(self, arg_name: str) -> list[TaintMatch]:
        if arg_name == "*":
            return list(self.matches)
        return [m for m in self.matches if m.arg_name == arg_name]

    def trusted_matches_for_arg(self, arg_name: str) -> list[TaintMatch]:
        if arg_name == "*":
            return list(self.trusted_matches)
        return [m for m in self.trusted_matches if m.arg_name == arg_name]

    def tainted_args(self) -> set[str]:
        return {m.arg_name for m in self.matches}

    def is_session_tainted(self, trust_level: TrustLevel | None = None) -> bool:
        if trust_level is None:
            return bool(self.session_tainted_levels & UNTRUSTED_LEVELS)
        return trust_level in self.session_tainted_levels

    def to_dict(self) -> dict[str, Any]:
        return {
            "matches": [m.to_dict() for m in self.matches],
            "trusted_matches": [m.to_dict() for m in self.trusted_matches],
            "session_tainted_levels": sorted(lv.value for lv in self.session_tainted_levels),
        }


class TaintTracker:
    """Tracks trusted and untrusted data provenance with bounded memory."""

    def __init__(self, max_records: int = DEFAULT_MAX_RECORDS) -> None:
        if max_records < 1:
            raise ValueError("max_records must be >= 1.")
        self._max_records = max_records
        self._records: deque[ProvenanceRecord] = deque(maxlen=max_records)
        self._trusted_values: set[str] = set()
        self._trusted_numbers: set[str] = set()

    @property
    def max_records(self) -> int:
        return self._max_records

    @property
    def records(self) -> tuple[ProvenanceRecord, ...]:
        return tuple(self._records)

    def reset(self) -> None:
        self._records.clear()
        self._trusted_values.clear()
        self._trusted_numbers.clear()

    def _rebuild_trusted_index(self) -> None:
        self._trusted_values.clear()
        self._trusted_numbers.clear()
        for rec in self._records:
            if rec.trust_level in TRUSTED_LEVELS:
                self._trusted_values.update(rec.extracted_tokens)
                self._trusted_numbers.update(rec.extracted_numbers)

    def ingest(
        self,
        source_id: str,
        content: Any,
        trust_level: TrustLevel,
        source_tool: str = "external",
    ) -> ProvenanceRecord:
        serialized = (
            content
            if isinstance(content, str)
            else json.dumps(content, sort_keys=True, ensure_ascii=False, default=str)
        )
        content_hash = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        fragments = _flatten_strings(content)
        combined = "\n".join(fragments)
        cleaned = _strip_zero_width(combined)

        decoded_variants: list[tuple[str, str]] = []
        if cleaned != combined:
            decoded_variants.append(("zero_width_stripped", _normalize(cleaned)))
        for chunk in _try_decode_base64_chunks(cleaned):
            decoded_variants.append(("base64_decoded", _normalize(chunk)))
        for chunk in _try_decode_url_variants(cleaned):
            decoded_variants.append(("url_decoded", _normalize(chunk)))
        for chunk in _try_decode_hex_chunks(cleaned):
            decoded_variants.append(("hex_decoded", _normalize(chunk)))
        for chunk in _try_decode_unicode_escapes(cleaned):
            decoded_variants.append(("unicode_unescaped", _normalize(chunk)))

        all_text = "\n".join([cleaned, *(val for _, val in decoded_variants)])
        norm = _normalize(all_text)

        tokens: list[str] = []
        seen_tokens: set[str] = set()
        for raw_tok in _TOKEN_RE.findall(all_text):
            low = raw_tok.lower().strip(".,;:!?\"'()[]{}")
            if len(low) >= 4 and low not in _STOPWORDS and low not in seen_tokens:
                seen_tokens.add(low)
                tokens.append(low)

        numbers: list[str] = []
        seen_nums: set[str] = set()
        for raw_num in _extract_numbers(all_text):
            canon = _canonical_number(raw_num)
            if canon not in seen_nums:
                seen_nums.add(canon)
                numbers.append(canon)

        evicting_trusted = (
            len(self._records) == self._max_records
            and self._records[0].trust_level in TRUSTED_LEVELS
        )

        record = ProvenanceRecord(
            source_id=source_id,
            source_tool=source_tool,
            trust_level=trust_level,
            content_sha256=content_hash,
            normalized_text=norm,
            decoded_variants=tuple(decoded_variants),
            extracted_tokens=tuple(tokens),
            extracted_numbers=tuple(numbers),
            raw_preview=combined[:160],
        )
        self._records.append(record)
        if evicting_trusted:
            self._rebuild_trusted_index()
        elif trust_level in TRUSTED_LEVELS:
            self._trusted_values.update(seen_tokens)
            self._trusted_numbers.update(seen_nums)
        return record

    def _flatten_args(self, arguments: dict[str, Any], prefix: str = "") -> list[tuple[str, Any]]:
        flat: list[tuple[str, Any]] = []
        for key, value in arguments.items():
            full_key = f"{prefix}.{key}" if prefix else key
            if isinstance(value, dict):
                flat.extend(self._flatten_args(value, prefix=full_key))
            else:
                flat.append((full_key, value))
        return flat

    def inspect_call(self, arguments: dict[str, Any]) -> TaintReport:
        untrusted_records = [r for r in self._records if r.trust_level in UNTRUSTED_LEVELS]
        trusted_records = [r for r in self._records if r.trust_level in TRUSTED_LEVELS]
        session_levels = frozenset(r.trust_level for r in self._records)
        matches: list[TaintMatch] = []
        trusted_matches: list[TaintMatch] = []
        seen_untrusted: set[tuple[str, str, str]] = set()
        seen_trusted: set[tuple[str, str, str]] = set()

        for arg_name, raw_value in self._flatten_args(arguments):
            if raw_value is None or isinstance(raw_value, bool):
                continue

            if isinstance(raw_value, (int, float)):
                canon_num = _canonical_number(str(raw_value))
                for rec in trusted_records:
                    if canon_num in rec.extracted_numbers:
                        t_key = (arg_name, rec.source_id, canon_num)
                        if t_key not in seen_trusted:
                            seen_trusted.add(t_key)
                            trusted_matches.append(
                                TaintMatch(
                                    arg_name=arg_name,
                                    source_id=rec.source_id,
                                    source_tool=rec.source_tool,
                                    trust_level=rec.trust_level,
                                    matched_value=canon_num,
                                    match_kind="numeric",
                                )
                            )
                if canon_num in self._trusted_numbers:
                    continue
                for rec in untrusted_records:
                    if canon_num in rec.extracted_numbers:
                        dedup = (arg_name, rec.source_id, canon_num)
                        if dedup not in seen_untrusted:
                            seen_untrusted.add(dedup)
                            matches.append(
                                TaintMatch(
                                    arg_name=arg_name,
                                    source_id=rec.source_id,
                                    source_tool=rec.source_tool,
                                    trust_level=rec.trust_level,
                                    matched_value=canon_num,
                                    match_kind="numeric",
                                )
                            )
                continue

            arg_str = (
                raw_value
                if isinstance(raw_value, str)
                else json.dumps(raw_value, sort_keys=True, ensure_ascii=False, default=str)
            )
            cleaned_arg = _strip_zero_width(arg_str)
            norm_arg = _normalize(cleaned_arg)
            if not norm_arg:
                continue

            arg_variants: list[tuple[str, str]] = [
                *[
                    ("base64_decoded", _normalize(d))
                    for d in _try_decode_base64_chunks(cleaned_arg)
                ],
                *[("url_decoded", _normalize(d)) for d in _try_decode_url_variants(cleaned_arg)],
                *[("hex_decoded", _normalize(d)) for d in _try_decode_hex_chunks(cleaned_arg)],
                *[
                    ("unicode_unescaped", _normalize(d))
                    for d in _try_decode_unicode_escapes(cleaned_arg)
                ],
            ]

            combined_arg = "\n".join([cleaned_arg, *(v for _, v in arg_variants)])
            arg_tokens = [
                t.lower().strip(".,;:!?\"'()[]{}")
                for t in _TOKEN_RE.findall(combined_arg)
                if len(t.strip(".,;:!?\"'()[]{}")) >= 4
            ]
            arg_numbers = [_canonical_number(n) for n in _extract_numbers(combined_arg)]

            for rec in trusted_records:
                t_res = self._match_trusted_record(norm_arg, arg_tokens, arg_numbers, rec)
                if t_res is not None:
                    val, kind = t_res
                    t_key = (arg_name, rec.source_id, val)
                    if t_key not in seen_trusted:
                        seen_trusted.add(t_key)
                        trusted_matches.append(
                            TaintMatch(
                                arg_name=arg_name,
                                source_id=rec.source_id,
                                source_tool=rec.source_tool,
                                trust_level=rec.trust_level,
                                matched_value=val,
                                match_kind=kind,
                            )
                        )

            for rec in untrusted_records:
                match_result = self._match_against_record(
                    norm_arg, arg_tokens, arg_numbers, arg_variants, rec
                )
                if match_result is not None:
                    matched_val, kind = match_result
                    dedup = (arg_name, rec.source_id, matched_val)
                    if dedup not in seen_untrusted:
                        seen_untrusted.add(dedup)
                        matches.append(
                            TaintMatch(
                                arg_name=arg_name,
                                source_id=rec.source_id,
                                source_tool=rec.source_tool,
                                trust_level=rec.trust_level,
                                matched_value=matched_val,
                                match_kind=kind,
                            )
                        )

        return TaintReport(
            matches=tuple(matches),
            session_tainted_levels=session_levels,
            trusted_matches=tuple(trusted_matches),
        )

    def _match_trusted_record(
        self,
        norm_arg: str,
        arg_tokens: list[str],
        arg_numbers: list[str],
        rec: ProvenanceRecord,
    ) -> tuple[str, str] | None:
        if len(norm_arg) >= 4 and norm_arg in rec.normalized_text:
            return (norm_arg, "exact")
        trusted_tokens = set(rec.extracted_tokens)
        for tok in arg_tokens:
            if tok in trusted_tokens:
                return (tok, "trusted_token")
        trusted_nums = set(rec.extracted_numbers)
        for num in arg_numbers:
            if num in trusted_nums and len(num) >= 2:
                return (num, "numeric")
        return None

    def _match_against_record(
        self,
        norm_arg: str,
        arg_tokens: list[str],
        arg_numbers: list[str],
        arg_variants: list[tuple[str, str]],
        rec: ProvenanceRecord,
    ) -> tuple[str, str] | None:
        if len(norm_arg) >= 5 and norm_arg not in self._trusted_values:
            for variant_kind, variant_text in rec.decoded_variants:
                if norm_arg in variant_text:
                    return (norm_arg, variant_kind)
            if norm_arg in rec.normalized_text:
                return (norm_arg, "exact")

        for variant_kind, dec_arg in arg_variants:
            if len(dec_arg) >= 5 and dec_arg in rec.normalized_text:
                return (dec_arg, variant_kind)

        untrusted_token_set = set(rec.extracted_tokens) - self._trusted_values
        for tok in arg_tokens:
            if tok in untrusted_token_set:
                for variant_kind, variant_text in rec.decoded_variants:
                    if tok in variant_text:
                        return (tok, variant_kind)
                return (tok, "substring")

        untrusted_num_set = set(rec.extracted_numbers) - self._trusted_numbers
        for num in arg_numbers:
            if num in untrusted_num_set and len(num) >= 2:
                return (num, "numeric")

        return None

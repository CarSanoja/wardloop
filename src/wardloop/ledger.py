"""Tamper-evident SHA-256 hash-chained SQLite audit ledger."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class LedgerEntry:
    """Single immutable audit entry linked to its predecessor by SHA-256."""

    seq: int
    timestamp: str
    event_type: str
    session_id: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "session_id": self.session_id,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


def _compute_entry_hash(
    seq: int,
    timestamp: str,
    event_type: str,
    session_id: str,
    payload_json: str,
    prev_hash: str,
) -> str:
    material = f"{seq}|{timestamp}|{event_type}|{session_id}|{payload_json}|{prev_hash}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class AuditLedger:
    """Append-only SQLite audit log with verifiable SHA-256 hash chaining."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._lock = threading.Lock()
        if self._db_path != ":memory:":
            path_obj = Path(self._db_path)
            path_obj.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_entries (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                session_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
            """
        )
        self._conn.commit()
        if self._db_path != ":memory:":
            with contextlib.suppress(OSError):
                os.chmod(self._db_path, 0o600)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def append(
        self,
        event_type: str,
        payload: dict[str, Any],
        session_id: str = "default",
    ) -> LedgerEntry:
        with self._lock:
            cur = self._conn.cursor()
            row = cur.execute(
                "SELECT seq, entry_hash FROM audit_entries ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            next_seq = 1 if row is None else int(row[0]) + 1
            prev_hash = GENESIS_HASH if row is None else str(row[1])
            timestamp = datetime.now(timezone.utc).isoformat()
            payload_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
            entry_hash = _compute_entry_hash(
                seq=next_seq,
                timestamp=timestamp,
                event_type=event_type,
                session_id=session_id,
                payload_json=payload_json,
                prev_hash=prev_hash,
            )
            cur.execute(
                """
                INSERT INTO audit_entries
                    (seq, timestamp, event_type, session_id, payload_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (next_seq, timestamp, event_type, session_id, payload_json, prev_hash, entry_hash),
            )
            self._conn.commit()
            return LedgerEntry(
                seq=next_seq,
                timestamp=timestamp,
                event_type=event_type,
                session_id=session_id,
                payload=json.loads(payload_json),
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )

    def recent(self, limit: int = 50) -> list[LedgerEntry]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT seq, timestamp, event_type, session_id, payload_json, prev_hash, entry_hash
                FROM audit_entries
                ORDER BY seq DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        entries = [
            LedgerEntry(
                seq=int(r[0]),
                timestamp=str(r[1]),
                event_type=str(r[2]),
                session_id=str(r[3]),
                payload=json.loads(str(r[4])),
                prev_hash=str(r[5]),
                entry_hash=str(r[6]),
            )
            for r in rows
        ]
        entries.reverse()
        return entries

    def verify_chain(self) -> tuple[bool, int, str]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT seq, timestamp, event_type, session_id, payload_json, prev_hash, entry_hash
                FROM audit_entries
                ORDER BY seq ASC
                """
            ).fetchall()
        expected_prev = GENESIS_HASH
        for idx, row in enumerate(rows, start=1):
            seq, ts, ev_type, sess, pjson, prev_hash, stored_hash = row
            if int(seq) != idx:
                return (False, idx - 1, f"Sequence gap detected at position {idx} (got {seq}).")
            if str(prev_hash) != expected_prev:
                return (False, idx - 1, f"Broken hash chain at seq={seq}.")
            recomputed = _compute_entry_hash(
                seq=int(seq),
                timestamp=str(ts),
                event_type=str(ev_type),
                session_id=str(sess),
                payload_json=str(pjson),
                prev_hash=str(prev_hash),
            )
            if recomputed != str(stored_hash):
                return (False, idx - 1, f"Tampered payload detected at seq={seq}.")
            expected_prev = str(stored_hash)
        return (True, len(rows), f"Verified {len(rows)} hash-chained entries cleanly.")

    def summarize(self) -> dict[str, Any]:
        """Aggregate event counts and triggered rule statistics for shadow/enforce analysis."""
        valid, total, detail = self.verify_chain()
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_type, payload_json FROM audit_entries ORDER BY seq ASC"
            ).fetchall()
        event_counts: dict[str, int] = {}
        rule_counts: dict[str, int] = {}
        tool_counts: dict[str, int] = {}
        for event_type, payload_json in rows:
            ev = str(event_type)
            event_counts[ev] = event_counts.get(ev, 0) + 1
            payload = json.loads(str(payload_json))
            if isinstance(payload, dict):
                rule_id = payload.get("matched_rule_id") or payload.get("rule_id")
                if isinstance(rule_id, str) and rule_id:
                    rule_counts[rule_id] = rule_counts.get(rule_id, 0) + 1
                tool_name = payload.get("tool")
                if isinstance(tool_name, str) and tool_name:
                    tool_counts[tool_name] = tool_counts.get(tool_name, 0) + 1
        return {
            "ledger_valid": valid,
            "total_entries": total,
            "detail": detail,
            "event_counts": event_counts,
            "rule_counts": dict(sorted(rule_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
            "tool_counts": dict(sorted(tool_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        }

"""SQLite registry for VektorBridge clients (S-09).

Stdlib ``sqlite3`` only — no paid service and no third-party runtime. The
registry keeps *versioned* records, append-only rebuild history, and explicit
active/candidate pointers, so a failed rebuild can never erase the previous
known-good client. Credential *values* are never stored: authentication is
recorded as kind/location/env-var metadata only.

Every mutation runs in a transaction and expired rebuild leases are released
on open, so an interrupted process is recoverable.
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

__all__ = ["Registry", "RegistryError", "LeaseError"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    canonical_url TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS client_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id INTEGER NOT NULL REFERENCES sites(id),
    version TEXT NOT NULL,
    artifact_dir TEXT NOT NULL,
    state TEXT NOT NULL,
    spec_json TEXT NOT NULL DEFAULT '{}',
    auth_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    UNIQUE(site_id, version)
);
CREATE TABLE IF NOT EXISTS active_pointer (
    site_id INTEGER PRIMARY KEY REFERENCES sites(id),
    version_id INTEGER NOT NULL REFERENCES client_versions(id),
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS candidate_pointer (
    site_id INTEGER PRIMARY KEY REFERENCES sites(id),
    version_id INTEGER NOT NULL REFERENCES client_versions(id),
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rebuild_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    site_id INTEGER NOT NULL REFERENCES sites(id),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    result TEXT NOT NULL,
    reason TEXT,
    from_version TEXT,
    to_version TEXT,
    lease_client TEXT
);
CREATE TABLE IF NOT EXISTS verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version_id INTEGER NOT NULL REFERENCES client_versions(id),
    verified_at TEXT NOT NULL,
    result TEXT NOT NULL,
    evidence_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS security_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version_id INTEGER NOT NULL REFERENCES client_versions(id),
    scanner TEXT NOT NULL,
    status TEXT NOT NULL,
    findings_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rebuild_leases (
    client_id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    acquired_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
"""


class RegistryError(Exception):
    """A registry invariant was violated."""


class LeaseError(RegistryError):
    """A rebuild lease is already held."""


# VB-12: a version may only be pointed at once it has passed verification and
# approval. A FAILED, GENERATED, STATIC_CHECKED, or unknown record must never
# become the active pointer just because a caller passed its id.
_ACTIVATABLE_STATES = {"approved", "active", "live_verified", "candidate"}


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Registry:
    def __init__(self, path):
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, timeout=5.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("PRAGMA busy_timeout=5000")
        with self.conn:
            self.conn.executescript(_SCHEMA)
        self._migrate()
        self.recover()
        self._harden()

    def _harden(self):
        """Keep the database and its WAL sidecars owner-only (VB-19).

        SQLite creates the database with the process umask (0644 under the
        usual 022), and ``-wal``/``-shm`` appear next to it on first write.
        Neither is more sensitive than the rest of the artifact store, which
        is 0600, so they must not be more readable either.
        """
        for suffix in ("", "-wal", "-shm", "-journal"):
            path = Path(self.path + suffix)
            if not path.exists():
                continue
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass

    def close(self):
        try:
            self.conn.close()
        finally:
            self._harden()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    def _migrate(self):
        """Add columns introduced after the first schema without data loss."""
        columns = {row["name"] for row in self.conn.execute(
            "PRAGMA table_info(rebuild_history)")}
        if "lease_client" not in columns:
            with self.conn:
                self.conn.execute(
                    "ALTER TABLE rebuild_history ADD COLUMN lease_client TEXT")

    # --- sites and versions ------------------------------------------------
    def upsert_site(self, canonical_url, name):
        with self.conn:
            row = self.conn.execute(
                "SELECT id FROM sites WHERE canonical_url = ?",
                (canonical_url,)).fetchone()
            if row:
                self.conn.execute("UPDATE sites SET name = ? WHERE id = ?",
                                  (name, row["id"]))
                return row["id"]
            cursor = self.conn.execute(
                "INSERT INTO sites (canonical_url, name, created_at) "
                "VALUES (?, ?, ?)", (canonical_url, name, _now()))
            return cursor.lastrowid

    def add_version(self, site_id, version, artifact_dir, state,
                    spec=None, auth=None):
        spec_json = json.dumps(spec or {}, sort_keys=True)
        auth_json = json.dumps(auth or [], sort_keys=True)
        with self.conn:
            cursor = self.conn.execute(
                "INSERT INTO client_versions (site_id, version, artifact_dir, "
                "state, spec_json, auth_json, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (site_id, version, str(artifact_dir), state, spec_json,
                 auth_json, _now()))
            return cursor.lastrowid

    def get_version(self, version_id):
        row = self.conn.execute(
            "SELECT * FROM client_versions WHERE id = ?",
            (version_id,)).fetchone()
        return dict(row) if row else None

    def versions(self, site_id):
        rows = self.conn.execute(
            "SELECT * FROM client_versions WHERE site_id = ? "
            "ORDER BY id", (site_id,)).fetchall()
        return [dict(row) for row in rows]

    def _assert_version_site(self, site_id, version_id):
        row = self.conn.execute(
            "SELECT site_id FROM client_versions WHERE id = ?",
            (version_id,)).fetchone()
        if row is None or row["site_id"] != site_id:
            raise RegistryError(
                f"version {version_id} does not belong to site {site_id}")

    def set_active(self, site_id, version_id):
        """Atomically point the site at a new active version (VB-12).

        The pointer is only moved to a version that is recorded as verified
        and approved. Passing a FAILED (or otherwise unverified) version id is
        refused instead of silently making it live.
        """
        self._assert_version_site(site_id, version_id)
        row = self.conn.execute(
            "SELECT state FROM client_versions WHERE id = ?",
            (version_id,)).fetchone()
        state = str((row["state"] if row else "") or "").strip().lower()
        if state not in _ACTIVATABLE_STATES:
            raise RegistryError(
                f"refusing to activate version {version_id}: recorded state "
                f"is {state or 'empty'!r}, expected one of "
                f"{sorted(_ACTIVATABLE_STATES)}")
        with self.conn:
            self.conn.execute(
                "INSERT INTO active_pointer (site_id, version_id, updated_at) "
                "VALUES (?, ?, ?) ON CONFLICT(site_id) DO UPDATE SET "
                "version_id = excluded.version_id, "
                "updated_at = excluded.updated_at",
                (site_id, version_id, _now()))

    def clear_active(self, site_id):
        """Remove the active pointer, used when a failed activation is undone."""
        with self.conn:
            self.conn.execute(
                "DELETE FROM active_pointer WHERE site_id = ?", (site_id,))

    def get_active(self, site_id):
        row = self.conn.execute(
            "SELECT v.* FROM active_pointer a "
            "JOIN client_versions v ON v.id = a.version_id "
            "WHERE a.site_id = ?", (site_id,)).fetchone()
        return dict(row) if row else None

    def set_candidate(self, site_id, version_id):
        self._assert_version_site(site_id, version_id)
        with self.conn:
            self.conn.execute(
                "INSERT INTO candidate_pointer (site_id, version_id, updated_at) "
                "VALUES (?, ?, ?) ON CONFLICT(site_id) DO UPDATE SET "
                "version_id = excluded.version_id, "
                "updated_at = excluded.updated_at",
                (site_id, version_id, _now()))

    def get_candidate(self, site_id):
        row = self.conn.execute(
            "SELECT v.* FROM candidate_pointer c "
            "JOIN client_versions v ON v.id = c.version_id "
            "WHERE c.site_id = ?", (site_id,)).fetchone()
        return dict(row) if row else None

    def clear_candidate(self, site_id):
        with self.conn:
            self.conn.execute(
                "DELETE FROM candidate_pointer WHERE site_id = ?", (site_id,))

    # --- history and evidence ---------------------------------------------
    def start_rebuild(self, site_id, from_version=None, lease_client=None):
        with self.conn:
            cursor = self.conn.execute(
                "INSERT INTO rebuild_history (site_id, started_at, result, "
                "from_version, lease_client) VALUES (?, ?, 'running', ?, ?)",
                (site_id, _now(), from_version, lease_client))
            return cursor.lastrowid

    def finish_rebuild(self, rebuild_id, result, reason=None,
                       to_version=None):
        with self.conn:
            self.conn.execute(
                "UPDATE rebuild_history SET finished_at = ?, result = ?, "
                "reason = ?, to_version = ? WHERE id = ?",
                (_now(), result, reason, to_version, rebuild_id))

    def rebuild_history(self, site_id):
        rows = self.conn.execute(
            "SELECT * FROM rebuild_history WHERE site_id = ? ORDER BY id",
            (site_id,)).fetchall()
        return [dict(row) for row in rows]

    def record_verification(self, version_id, result, evidence=None):
        with self.conn:
            self.conn.execute(
                "INSERT INTO verifications (version_id, verified_at, result, "
                "evidence_json) VALUES (?, ?, ?, ?)",
                (version_id, _now(), result,
                 json.dumps(evidence or {}, sort_keys=True)))

    def record_security_evidence(self, version_id, scanner, status,
                                 findings=None):
        with self.conn:
            self.conn.execute(
                "INSERT INTO security_evidence (version_id, scanner, status, "
                "findings_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (version_id, scanner, status,
                 json.dumps(findings or [], sort_keys=True), _now()))

    # --- leases and recovery ----------------------------------------------
    def acquire_lease(self, client_id, owner, ttl_s=300):
        """Acquire a per-client rebuild lease; raises LeaseError if held."""
        now = time.time()
        with self.conn:
            self.conn.execute(
                "DELETE FROM rebuild_leases WHERE expires_at <= ?", (now,))
            try:
                self.conn.execute(
                    "INSERT INTO rebuild_leases (client_id, owner, "
                    "acquired_at, expires_at) VALUES (?, ?, ?, ?)",
                    (client_id, owner, now, now + ttl_s))
            except sqlite3.IntegrityError:
                raise LeaseError(
                    f"rebuild lease for {client_id} is already held") from None

    def release_lease(self, client_id, owner=None):
        with self.conn:
            if owner is None:
                self.conn.execute(
                    "DELETE FROM rebuild_leases WHERE client_id = ?",
                    (client_id,))
            else:
                self.conn.execute(
                    "DELETE FROM rebuild_leases WHERE client_id = ? AND "
                    "owner = ?", (client_id, owner))

    def lease_held(self, client_id):
        row = self.conn.execute(
            "SELECT 1 FROM rebuild_leases WHERE client_id = ? AND "
            "expires_at > ?", (client_id, time.time())).fetchone()
        return row is not None

    def renew_lease(self, client_id, owner, ttl_s=300):
        """Extend a lease this owner still holds; raises LeaseError if lost."""
        now = time.time()
        with self.conn:
            cursor = self.conn.execute(
                "UPDATE rebuild_leases SET expires_at = ? WHERE client_id = ? "
                "AND owner = ?", (now + ttl_s, client_id, owner))
            if cursor.rowcount != 1:
                raise LeaseError(
                    f"rebuild lease for {client_id} is not held by {owner}")

    def recover(self):
        """Release expired leases and repair dangling pointers.

        Called on construction so a crash mid-rebuild cannot leave a site
        permanently locked or pointing at a missing version. A rebuild that is
        still running while another process holds its live lease is left alone
        (VB-07): only expired or owner-less jobs are marked abandoned.
        """
        report = {"expired_leases": 0, "dangling_active": 0,
                  "dangling_candidate": 0, "running_rebuilds": 0}
        now = time.time()
        with self.conn:
            cursor = self.conn.execute(
                "DELETE FROM rebuild_leases WHERE expires_at <= ?", (now,))
            report["expired_leases"] = cursor.rowcount
            for table, key in (("active_pointer", "dangling_active"),
                               ("candidate_pointer", "dangling_candidate")):
                # Table name comes only from the hardcoded tuple above,
                # never from input; values stay parameterised elsewhere.
                query = (f"DELETE FROM {table} "  # nosec B608
                         "WHERE version_id NOT IN "
                         "(SELECT id FROM client_versions)")
                cursor = self.conn.execute(query)
                report[key] = cursor.rowcount
            live_leases = {
                row["client_id"] for row in self.conn.execute(
                    "SELECT client_id FROM rebuild_leases WHERE expires_at > ?",
                    (now,))}
            abandoned = 0
            rows = self.conn.execute(
                "SELECT id, lease_client FROM rebuild_history "
                "WHERE result = 'running'").fetchall()
            for row in rows:
                lease = row["lease_client"]
                if lease and lease in live_leases:
                    continue
                self.conn.execute(
                    "UPDATE rebuild_history SET result = 'abandoned', "
                    "finished_at = ?, reason = 'process restart' WHERE id = ?",
                    (_now(), row["id"]))
                abandoned += 1
            report["running_rebuilds"] = abandoned
        return report

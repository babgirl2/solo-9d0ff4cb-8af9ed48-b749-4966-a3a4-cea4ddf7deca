"""Durable, transactional lease state for one fixed DHCPv4 pool.

All allocation decisions happen inside a single SQLite `BEGIN IMMEDIATE`
transaction, so a concurrent handler can never observe the same free address
twice. A lease row is committed (with `synchronous=FULL`) before the caller is
allowed to emit an OFFER or ACK. Offers and bound leases are both persisted,
which is what makes offer validity and confirmed leases survive a restart.

Confirmed ownership is additionally kept as append-only assignment intervals:
one row covers `[starts_at, effective_end)`, where a renewal only extends
`valid_until` and release/DECLINE/expiry close the row. The row is written in
the same transaction as the bound lease, so an ACK can only leave the process
after both facts are durable, and a failed commit leaves neither behind.
"""

from __future__ import annotations

import fcntl
import ipaddress
import json
import os
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

from ..config import Settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS leases (
    ip TEXT PRIMARY KEY,
    client_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('offered', 'bound', 'declined')),
    hostname TEXT,
    client_mac TEXT,
    xid INTEGER,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS leases_one_per_client
    ON leases(client_key) WHERE status IN ('offered', 'bound');
CREATE INDEX IF NOT EXISTS leases_expires ON leases(expires_at);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at REAL NOT NULL,
    category TEXT NOT NULL,
    message_type TEXT,
    xid INTEGER,
    client_key TEXT,
    ip TEXT,
    detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_at ON events(at);
-- Append-only history of ownership the server actually confirmed. One row is
-- one assignment interval for (ip, client): [starts_at, effective_end).
-- `valid_until` is the lease expiry last acknowledged to the client (extended
-- by renewal); `effective_end` additionally records an early end caused by
-- RELEASE, DECLINE or expiry, and can never exceed `valid_until`.
CREATE TABLE IF NOT EXISTS lease_assignments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip TEXT NOT NULL,
    client_key TEXT NOT NULL,
    client_mac TEXT,
    hostname TEXT,
    started_at REAL NOT NULL,
    valid_until REAL NOT NULL CHECK (valid_until >= started_at),
    effective_end REAL CHECK (
        effective_end IS NULL OR effective_end >= started_at
    ),
    end_reason TEXT CHECK (
        end_reason IS NULL OR end_reason IN ('release', 'decline', 'expired')
    ),
    -- Time of the most recent DHCPACK that confirmed/extended this interval.
    confirmed_at REAL NOT NULL,
    xid INTEGER,
    server_id TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
-- A closed interval may not overlap any other interval for the same address.
CREATE UNIQUE INDEX IF NOT EXISTS lease_assignments_open_per_ip
    ON lease_assignments(ip) WHERE effective_end IS NULL;
CREATE INDEX IF NOT EXISTS lease_assignments_ip
    ON lease_assignments(ip, started_at);
CREATE INDEX IF NOT EXISTS lease_assignments_client
    ON lease_assignments(client_key, started_at);
"""


@dataclass(frozen=True)
class Lease:
    ip: str
    client_key: str
    status: str
    hostname: str | None
    client_mac: str | None
    xid: int | None
    created_at: float
    updated_at: float
    expires_at: float

    def as_dict(self, now: float) -> dict:
        return {
            "ip": self.ip,
            "client_key": self.client_key,
            "status": self.status,
            "hostname": self.hostname,
            "client_mac": self.client_mac,
            "xid": f"0x{self.xid:08x}" if self.xid is not None else None,
            "created_at": iso(self.created_at),
            "updated_at": iso(self.updated_at),
            "expires_at": iso(self.expires_at),
            "remaining_seconds": max(0, int(self.expires_at - now + 0.999)),
        }


def iso(timestamp: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(timestamp))


def iso_ms(timestamp: float) -> str:
    """Millisecond UTC ISO-8601, so a returned instant round-trips into `at`."""
    seconds = int(timestamp)
    millis = int(round((timestamp - seconds) * 1000))
    if millis == 1000:
        seconds, millis = seconds + 1, 0
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds)) + f".{millis:03d}Z"


def iso_or_none(timestamp: float | None) -> str | None:
    # time.gmtime(None) means "now", so a missing bound must never reach it.
    return None if timestamp is None else iso_ms(timestamp)


END_REASON_LABEL = {
    "release": "客户端 RELEASE",
    "decline": "客户端 DECLINE（地址被拒绝）",
    "expired": "租期到期",
}


@dataclass(frozen=True)
class Assignment:
    """One server-confirmed ownership interval for an address."""

    id: int
    ip: str
    client_key: str
    client_mac: str | None
    hostname: str | None
    started_at: float
    valid_until: float
    effective_end: float
    end_reason: str | None
    confirmed_at: float
    xid: int | None
    server_id: str

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "ip": self.ip,
            "client_key": self.client_key,
            "client_mac": self.client_mac,
            "hostname": self.hostname,
            "starts_at": iso_ms(self.started_at),
            "valid_until": iso_ms(self.valid_until),
            "effective_end": iso_or_none(self.effective_end),
            "end_reason": self.end_reason,
            "end_reason_label": (
                END_REASON_LABEL.get(self.end_reason, self.end_reason)
                if self.end_reason is not None
                else "仍在有效期内"
            ),
            "confirmed_at": iso_ms(self.confirmed_at),
            # RFC 2131 section 4.4.5: option 54 is the source of the ACK.
            "evidence": {
                "message_type": "DHCPACK",
                "server_id": self.server_id,
                "xid": f"0x{self.xid:08x}" if self.xid is not None else None,
                "confirmed_at": iso_ms(self.confirmed_at),
            },
        }


@dataclass(frozen=True)
class OwnershipResult:
    """Answer for one (address, instant): who was confirmed, plus live state.

    `assignment` comes purely from the confirmed-ownership history, so it is
    historically accurate even when asked about the past. `live_status` is a
    separate snapshot of the address in the *current* lease table; it is only
    meaningful for "now" and is reported alongside, never mixed into the
    historical answer.
    """

    ip: str
    at: float
    assignment: Assignment | None
    live_status: str  # "bound" | "offered" | "declined" | "free"
    live_client_key: str | None = None

    @property
    def has_reservation(self) -> bool:
        return self.assignment is None and self.live_status in ("offered", "declined")

    def as_dict(self) -> dict:
        found = self.assignment is not None
        if found:
            conclusion = "确认归属"
            detail = "该时刻服务器已确认此地址归属此设备"
        elif self.live_status == "offered":
            conclusion = "无已确认归属"
            detail = "该时刻没有已确认归属；该地址目前只有 OFFER 预留，尚未确认"
        elif self.live_status == "declined":
            conclusion = "无已确认归属"
            detail = "该时刻没有已确认归属；该地址目前处于 DECLINE 隔离中"
        else:
            conclusion = "无已确认归属"
            detail = "该时刻没有已确认归属；该地址处于地址空档（空闲）"
        return {
            "ip": self.ip,
            "at": iso_ms(self.at),
            "found": found,
            "conclusion": conclusion,
            "detail": detail,
            "assignment": self.assignment.as_dict() if found else None,
            "live": {
                "status": self.live_status,
                "client_key": self.live_client_key,
            },
            "has_reservation": self.has_reservation,
        }


def _row_to_assignment(row: sqlite3.Row) -> Assignment:
    return Assignment(
        id=row["id"],
        ip=row["ip"],
        client_key=row["client_key"],
        client_mac=row["client_mac"],
        hostname=row["hostname"],
        started_at=row["started_at"],
        valid_until=row["valid_until"],
        effective_end=row["effective_end"],
        end_reason=row["end_reason"],
        confirmed_at=row["confirmed_at"],
        xid=row["xid"],
        server_id=row["server_id"],
    )


@dataclass(frozen=True)
class OfferResult:
    kind: str  # "offer" | "exhausted"
    ip: str | None = None
    reused: bool = False
    reason: str | None = None


@dataclass(frozen=True)
class RequestResult:
    kind: str  # "ack" | "nak" | "ignore"
    ip: str | None = None
    reason: str | None = None


@dataclass(frozen=True)
class SimpleResult:
    kind: str
    ip: str | None = None
    reason: str | None = None


def _fingerprint(settings: Settings) -> str:
    return json.dumps(
        {
            "pool_start": str(settings.pool_start),
            "pool_end": str(settings.pool_end),
            "subnet_mask": str(settings.subnet_mask),
            "server_id": str(settings.server_identifier),
        },
        sort_keys=True,
    )


class LeaseStore:
    """SQLite-backed lease store. Safe to call from multiple threads."""

    def __init__(
        self,
        settings: Settings,
        *,
        clock: Callable[[], float] = time.time,
        acquire_process_lock: bool = True,
    ) -> None:
        self.settings = settings
        self._clock = clock
        self._lock = threading.RLock()
        self._event_writes = 0
        self._closed = False
        self._lock_file = None
        # Drill-only switch; see inject_next_commit_failure().
        self._commit_failures_left = 0

        path = Path(settings.db_path)
        if path.parent and str(path.parent) not in ("", "."):
            path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path = str(path)

        if acquire_process_lock:
            self._acquire_process_lock()
        try:
            self._initialize_schema()
        except BaseException:
            self.close()
            raise

    # -- lifecycle ---------------------------------------------------------

    def _acquire_process_lock(self) -> None:
        lock_path = self.db_path + ".lock"
        handle = open(lock_path, "a+", encoding="utf-8")
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            handle.close()
            raise RuntimeError(
                f"another DHCP server process already owns {self.db_path}"
            ) from exc
        handle.seek(0)
        handle.truncate()
        handle.write(f"{os.getpid()}\n")
        handle.flush()
        self._lock_file = handle

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._lock_file is not None:
            try:
                fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_UN)
            finally:
                self._lock_file.close()
                self._lock_file = None

    def __enter__(self) -> "LeaseStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- sqlite plumbing ---------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _initialize_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.executescript(SCHEMA)
                fingerprint = _fingerprint(self.settings)
                row = conn.execute(
                    "SELECT value FROM meta WHERE key = 'pool_fingerprint'"
                ).fetchone()
                if row is None:
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES ('pool_fingerprint', ?)",
                        (fingerprint,),
                    )
                elif row["value"] != fingerprint:
                    raise RuntimeError(
                        "database belongs to a different pool/server configuration; "
                        f"expected {row['value']}, got {fingerprint}. "
                        "Use a fresh DHCP_DB_PATH for a different pool."
                    )
                pool = {str(ip) for ip in self.settings.pool_ips()}
                outside = [
                    row["ip"]
                    for row in conn.execute("SELECT ip FROM leases").fetchall()
                    if row["ip"] not in pool
                ]
                if outside:
                    raise RuntimeError(
                        "database contains leases outside the configured pool: "
                        + ", ".join(sorted(outside))
                    )
            finally:
                conn.close()

    def inject_next_commit_failure(self, count: int = 1) -> None:
        """Drill hook: make the next `count` lease commits fail after SQL runs.

        The failure is raised before COMMIT, exactly like a full/failing disk:
        the transaction rolls back and the caller must not reply ACK/OFFER.
        """
        with self._lock:
            self._commit_failures_left = max(0, int(count))

    def _commit(self, conn: sqlite3.Connection) -> None:
        with self._lock:
            if self._commit_failures_left > 0:
                self._commit_failures_left -= 1
                raise OSError("injected commit failure (drill)")
        conn.execute("COMMIT")

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        """One serialized write transaction. Commit happens before returning."""
        with self._lock:
            if self._closed:
                raise RuntimeError("lease store is closed")
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    yield conn
                    self._commit(conn)
                except BaseException:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                    raise
            finally:
                conn.close()

    def _purge_expired(self, conn: sqlite3.Connection, now: float) -> None:
        expired = conn.execute(
            "SELECT ip, client_key, status, expires_at FROM leases WHERE expires_at <= ?",
            (now,),
        ).fetchall()
        if not expired:
            return
        for row in expired:
            label = {
                "bound": "LEASE_EXPIRED",
                "offered": "OFFER_EXPIRED",
                "declined": "DECLINE_QUARANTINE_ENDED",
            }.get(row["status"], "LEASE_EXPIRED")
            if row["status"] in ("bound", "declined"):
                # Close the ownership interval at its own expiry (not at sweep
                # time) so intervals never overlap a later assignment.
                conn.execute(
                    "UPDATE lease_assignments SET effective_end = valid_until, "
                    "end_reason = 'expired', updated_at = ? "
                    "WHERE ip = ? AND effective_end IS NULL",
                    (now, row["ip"]),
                )
            conn.execute(
                "INSERT INTO events(at, category, message_type, client_key, ip, detail) "
                "VALUES (?, 'expire', ?, ?, ?, ?)",
                (
                    now,
                    label,
                    row["client_key"],
                    row["ip"],
                    json.dumps(
                        {
                            "status": row["status"],
                            "expired_at": iso(row["expires_at"]),
                        }
                    ),
                ),
            )
        conn.execute("DELETE FROM leases WHERE expires_at <= ?", (now,))

    @staticmethod
    def _row_to_lease(row: sqlite3.Row) -> Lease:
        return Lease(
            ip=row["ip"],
            client_key=row["client_key"],
            status=row["status"],
            hostname=row["hostname"],
            client_mac=row["client_mac"],
            xid=row["xid"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            expires_at=row["expires_at"],
        )

    def _active_for_client(
        self, conn: sqlite3.Connection, client_key: str, now: float
    ) -> sqlite3.Row | None:
        return conn.execute(
            "SELECT * FROM leases WHERE client_key = ? "
            "AND status IN ('offered', 'bound') AND expires_at > ?",
            (client_key, now),
        ).fetchone()

    # -- confirmed ownership history --------------------------------------

    def _open_assignment(
        self,
        conn: sqlite3.Connection,
        *,
        now: float,
        ip: str,
        client_key: str,
        client_mac: str | None,
        hostname: str | None,
        valid_until: float,
        xid: int | None,
    ) -> None:
        """Start a new confirmed interval at `now` (inside the ACK transaction).

        Assert the no-overlap invariant before inserting: the previous interval
        for this address must have ended at or before `now`. Expiry closes at
        the lease's own expiry time, so this holds even for late sweepers.
        """
        overlap = conn.execute(
            "SELECT effective_end FROM lease_assignments "
            "WHERE ip = ? AND (effective_end IS NULL OR effective_end > ?) "
            "LIMIT 1",
            (ip, now),
        ).fetchone()
        if overlap is not None:
            raise RuntimeError(
                f"refusing overlapping ownership interval for {ip} at {iso(now)}"
            )
        conn.execute(
            "INSERT INTO lease_assignments(ip, client_key, client_mac, hostname, "
            "started_at, valid_until, effective_end, end_reason, confirmed_at, "
            "xid, server_id, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?, ?, ?)",
            (
                ip,
                client_key,
                client_mac,
                hostname,
                now,
                valid_until,
                now,
                xid,
                str(self.settings.server_identifier),
                now,
                now,
            ),
        )

    def _extend_assignment(
        self,
        conn: sqlite3.Connection,
        *,
        now: float,
        ip: str,
        client_key: str,
        client_mac: str | None,
        hostname: str | None,
        valid_until: float,
        xid: int | None,
    ) -> None:
        """Renewal: extend the device's open interval, never start a new one."""
        row = conn.execute(
            "SELECT id, valid_until FROM lease_assignments "
            "WHERE ip = ? AND client_key = ? AND effective_end IS NULL "
            "ORDER BY started_at DESC LIMIT 1",
            (ip, client_key),
        ).fetchone()
        if row is None:
            # The live lease says bound but no interval is open (for example an
            # upgraded database). Starting one now is still truthful: this ACK
            # is the confirmation we can point at.
            self._open_assignment(
                conn,
                now=now,
                ip=ip,
                client_key=client_key,
                client_mac=client_mac,
                hostname=hostname,
                valid_until=valid_until,
                xid=xid,
            )
            return
        conn.execute(
            "UPDATE lease_assignments SET valid_until = ?, confirmed_at = ?, "
            "updated_at = ?, xid = ?, "
            "client_mac = COALESCE(?, client_mac), "
            "hostname = COALESCE(?, hostname) WHERE id = ?",
            (
                max(row["valid_until"], valid_until),
                now,
                now,
                xid,
                client_mac,
                hostname,
                row["id"],
            ),
        )

    def _close_open_assignment(
        self,
        conn: sqlite3.Connection,
        *,
        now: float,
        ip: str,
        client_key: str | None,
        reason: str,
    ) -> None:
        """End an open interval early, at the event time (bounded by validity)."""
        rows = conn.execute(
            "SELECT id, started_at, valid_until FROM lease_assignments "
            "WHERE ip = ? AND effective_end IS NULL",
            (ip,),
        ).fetchall()
        for row in rows:
            if client_key is not None:
                owner = conn.execute(
                    "SELECT client_key FROM lease_assignments WHERE id = ?",
                    (row["id"],),
                ).fetchone()
                if owner is None or owner["client_key"] != client_key:
                    continue
            end = min(max(now, row["started_at"]), row["valid_until"])
            conn.execute(
                "UPDATE lease_assignments SET effective_end = ?, end_reason = ?, "
                "updated_at = ? WHERE id = ?",
                (end, reason, now, row["id"]),
            )

    def _log_event(
        self,
        conn: sqlite3.Connection,
        *,
        now: float,
        category: str,
        message_type: str | None,
        xid: int | None,
        client_key: str | None,
        ip: str | None,
        detail: dict,
    ) -> None:
        conn.execute(
            "INSERT INTO events(at, category, message_type, xid, client_key, ip, detail) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                now,
                category,
                message_type,
                xid,
                client_key,
                ip,
                json.dumps(detail, separators=(",", ":")),
            ),
        )
        self._event_writes += 1
        if self._event_writes % 500 == 0:
            # Keep the audit trail bounded without a separate maintenance job.
            conn.execute(
                "DELETE FROM events WHERE id <= "
                "(SELECT COALESCE(MAX(id), 0) - 5000 FROM events)"
            )

    # -- DHCP operations ---------------------------------------------------

    def offer(
        self,
        *,
        client_key: str,
        client_mac: str | None,
        hostname: str | None,
        xid: int,
    ) -> OfferResult:
        """Reserve an address for a DISCOVER, idempotently for retransmissions."""
        with self._transaction() as conn:
            now = self._clock()
            self._purge_expired(conn, now)
            existing = self._active_for_client(conn, client_key, now)
            if existing is not None:
                if existing["status"] == "offered":
                    conn.execute(
                        "UPDATE leases SET expires_at = ?, updated_at = ?, "
                        "hostname = COALESCE(?, hostname), client_mac = COALESCE(?, client_mac), "
                        "xid = ? WHERE ip = ?",
                        (
                            now + self.settings.offer_ttl,
                            now,
                            hostname,
                            client_mac,
                            xid,
                            existing["ip"],
                        ),
                    )
                else:
                    conn.execute(
                        "UPDATE leases SET updated_at = ?, "
                        "hostname = COALESCE(?, hostname), client_mac = COALESCE(?, client_mac), "
                        "xid = ? WHERE ip = ?",
                        (now, hostname, client_mac, xid, existing["ip"]),
                    )
                self._log_event(
                    conn,
                    now=now,
                    category="lease",
                    message_type="DHCPOFFER",
                    xid=xid,
                    client_key=client_key,
                    ip=existing["ip"],
                    detail={
                        "action": "reuse-reservation",
                        "status": existing["status"],
                    },
                )
                return OfferResult(
                    kind="offer",
                    ip=existing["ip"],
                    reused=True,
                )

            used = {
                row["ip"] for row in conn.execute("SELECT ip FROM leases").fetchall()
            }
            selected: str | None = None
            for candidate in self.settings.pool_ips():
                if str(candidate) not in used:
                    selected = str(candidate)
                    break
            if selected is None:
                self._log_event(
                    conn,
                    now=now,
                    category="lease",
                    message_type="DHCPOFFER",
                    xid=xid,
                    client_key=client_key,
                    ip=None,
                    detail={"action": "pool-exhausted"},
                )
                return OfferResult(kind="exhausted", reason="address pool exhausted")

            conn.execute(
                "INSERT INTO leases(ip, client_key, status, hostname, client_mac, xid, "
                "created_at, updated_at, expires_at) "
                "VALUES (?, ?, 'offered', ?, ?, ?, ?, ?, ?)",
                (
                    selected,
                    client_key,
                    hostname,
                    client_mac,
                    xid,
                    now,
                    now,
                    now + self.settings.offer_ttl,
                ),
            )
            self._log_event(
                conn,
                now=now,
                category="lease",
                message_type="DHCPOFFER",
                xid=xid,
                client_key=client_key,
                ip=selected,
                detail={"action": "reserve", "status": "offered"},
            )
            return OfferResult(kind="offer", ip=selected)

    def request(
        self,
        *,
        client_key: str,
        client_mac: str | None,
        hostname: str | None,
        xid: int,
        requested_ip: ipaddress.IPv4Address | None,
        ciaddr: ipaddress.IPv4Address,
        server_id: ipaddress.IPv4Address | None,
    ) -> RequestResult:
        """Bind/renew only a still-valid reservation owned by this client."""
        with self._transaction() as conn:
            now = self._clock()
            self._purge_expired(conn, now)

            target: ipaddress.IPv4Address | None = requested_ip
            if target is None and ciaddr != ipaddress.IPv4Address("0.0.0.0"):
                target = ciaddr

            if server_id is not None and server_id != self.settings.server_identifier:
                # The client selected another server. Withdraw only our still
                # offered reservation; never touch a bound lease here.
                if target is not None:
                    conn.execute(
                        "DELETE FROM leases WHERE ip = ? AND client_key = ? "
                        "AND status = 'offered'",
                        (str(target), client_key),
                    )
                    self._log_event(
                        conn,
                        now=now,
                        category="lease",
                        message_type="DHCPREQUEST",
                        xid=xid,
                        client_key=client_key,
                        ip=str(target),
                        detail={"action": "withdraw-offer", "other_server": str(server_id)},
                    )
                return RequestResult(
                    kind="ignore", ip=str(target) if target else None,
                    reason=f"client selected server {server_id}",
                )

            if target is None:
                self._log_event(
                    conn,
                    now=now,
                    category="lease",
                    message_type="DHCPREQUEST",
                    xid=xid,
                    client_key=client_key,
                    ip=None,
                    detail={"action": "nak", "reason": "no requested address"},
                )
                return RequestResult(kind="nak", reason="no requested address")

            row = conn.execute(
                "SELECT * FROM leases WHERE ip = ?", (str(target),)
            ).fetchone()
            if row is None:
                reason = "no valid reservation for this address"
            elif row["client_key"] != client_key:
                reason = "address is reserved for a different client"
            elif row["status"] not in ("offered", "bound"):
                reason = "address is not available for this client"
            elif row["expires_at"] <= now:
                # Normally purged above; this is defence in depth.
                reason = "reservation has expired"
            else:
                was_bound = row["status"] == "bound"
                valid_until = now + self.settings.lease_time
                conn.execute(
                    "UPDATE leases SET status = 'bound', client_key = ?, "
                    "client_mac = COALESCE(?, client_mac), "
                    "hostname = COALESCE(?, hostname), "
                    "updated_at = ?, expires_at = ?, xid = ? WHERE ip = ?",
                    (
                        client_key,
                        client_mac,
                        hostname,
                        now,
                        valid_until,
                        xid,
                        str(target),
                    ),
                )
                bound = conn.execute(
                    "SELECT client_mac, hostname FROM leases WHERE ip = ?",
                    (str(target),),
                ).fetchone()
                # Identity fields are COALESCEd onto the lease: a REQUEST that
                # omits the hostname must not erase what DISCOVER learnt.
                bound_mac = bound["client_mac"] if bound is not None else client_mac
                bound_hostname = bound["hostname"] if bound is not None else hostname
                if was_bound:
                    # Renewal: the same ownership interval simply gets longer.
                    self._extend_assignment(
                        conn,
                        now=now,
                        ip=str(target),
                        client_key=client_key,
                        client_mac=bound_mac,
                        hostname=bound_hostname,
                        valid_until=valid_until,
                        xid=xid,
                    )
                else:
                    self._open_assignment(
                        conn,
                        now=now,
                        ip=str(target),
                        client_key=client_key,
                        client_mac=bound_mac,
                        hostname=bound_hostname,
                        valid_until=valid_until,
                        xid=xid,
                    )
                self._log_event(
                    conn,
                    now=now,
                    category="lease",
                    message_type="DHCPACK",
                    xid=xid,
                    client_key=client_key,
                    ip=str(target),
                    detail={
                        "action": "renew" if row["status"] == "bound" else "bind",
                        "lease_time": self.settings.lease_time,
                    },
                )
                return RequestResult(kind="ack", ip=str(target))

            self._log_event(
                conn,
                now=now,
                category="lease",
                message_type="DHCPNAK",
                xid=xid,
                client_key=client_key,
                ip=str(target),
                detail={"action": "nak", "reason": reason},
            )
            return RequestResult(kind="nak", ip=str(target), reason=reason)

    def release(
        self,
        *,
        client_key: str,
        xid: int,
        ciaddr: ipaddress.IPv4Address,
        server_id: ipaddress.IPv4Address | None,
    ) -> SimpleResult:
        with self._transaction() as conn:
            now = self._clock()
            self._purge_expired(conn, now)
            target = str(ciaddr)
            row = conn.execute(
                "SELECT * FROM leases WHERE ip = ?", (target,)
            ).fetchone()
            if server_id is not None and server_id != self.settings.server_identifier:
                reason = "release is for a different server"
                kind = "ignored"
            elif row is None:
                reason = "no active lease for this address"
                kind = "ignored"
            elif row["client_key"] != client_key:
                reason = "lease belongs to a different client"
                kind = "ignored"
            elif row["status"] not in ("offered", "bound"):
                reason = "address is not leased to a client"
                kind = "ignored"
            else:
                self._close_open_assignment(
                    conn, now=now, ip=target, client_key=None, reason="release"
                )
                conn.execute("DELETE FROM leases WHERE ip = ?", (target,))
                self._log_event(
                    conn,
                    now=now,
                    category="lease",
                    message_type="DHCPRELEASE",
                    xid=xid,
                    client_key=client_key,
                    ip=target,
                    detail={"action": "release", "previous_status": row["status"]},
                )
                return SimpleResult(kind="released", ip=target)
            self._log_event(
                conn,
                now=now,
                category="lease",
                message_type="DHCPRELEASE",
                xid=xid,
                client_key=client_key,
                ip=target,
                detail={"action": "ignore-release", "reason": reason},
            )
            return SimpleResult(kind=kind, ip=target, reason=reason)

    def decline(
        self,
        *,
        client_key: str,
        xid: int,
        requested_ip: ipaddress.IPv4Address | None,
        server_id: ipaddress.IPv4Address | None,
    ) -> SimpleResult:
        """Quarantine an address this client had reserved (defensive support)."""
        with self._transaction() as conn:
            now = self._clock()
            self._purge_expired(conn, now)
            if requested_ip is None:
                return SimpleResult(kind="ignored", reason="no declined address")
            if server_id is not None and server_id != self.settings.server_identifier:
                return SimpleResult(
                    kind="ignored", ip=str(requested_ip),
                    reason="decline is for a different server",
                )
            row = conn.execute(
                "SELECT * FROM leases WHERE ip = ?", (str(requested_ip),)
            ).fetchone()
            if (
                row is None
                or row["client_key"] != client_key
                or row["status"] not in ("offered", "bound")
            ):
                self._log_event(
                    conn,
                    now=now,
                    category="lease",
                    message_type="DHCPDECLINE",
                    xid=xid,
                    client_key=client_key,
                    ip=str(requested_ip),
                    detail={"action": "ignore-decline", "reason": "not owned by client"},
                )
                return SimpleResult(
                    kind="ignored", ip=str(requested_ip),
                    reason="not owned by client",
                )
            # Keep the row occupied until the quarantine ends; client_key is
            # retained for the audit trail but the unique active index no
            # longer applies to declined rows.
            self._close_open_assignment(
                conn, now=now, ip=str(requested_ip), client_key=None,
                reason="decline",
            )
            conn.execute(
                "UPDATE leases SET status = 'declined', updated_at = ?, expires_at = ? "
                "WHERE ip = ?",
                (now, now + self.settings.decline_quarantine, str(requested_ip)),
            )
            self._log_event(
                conn,
                now=now,
                category="lease",
                message_type="DHCPDECLINE",
                xid=xid,
                client_key=client_key,
                ip=str(requested_ip),
                detail={"action": "quarantine", "seconds": self.settings.decline_quarantine},
            )
            return SimpleResult(kind="quarantined", ip=str(requested_ip))

    # -- observation -------------------------------------------------------

    def list_leases(self) -> list[dict]:
        now = self._clock()
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM leases WHERE expires_at > ?", (now,)
                ).fetchall()
            finally:
                conn.close()
        leases = [self._row_to_lease(row) for row in rows]
        leases.sort(key=lambda lease: int(ipaddress.IPv4Address(lease.ip)))
        return [lease.as_dict(now) for lease in leases]

    def stats(self) -> dict:
        now = self._clock()
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT status, COUNT(*) AS n FROM leases "
                    "WHERE expires_at > ? GROUP BY status",
                    (now,),
                ).fetchall()
            finally:
                conn.close()
        counts = {"offered": 0, "bound": 0, "declined": 0}
        for row in rows:
            counts[row["status"]] = row["n"]
        active = sum(counts.values())
        return {
            "pool_start": str(self.settings.pool_start),
            "pool_end": str(self.settings.pool_end),
            "pool_size": self.settings.pool_size,
            "offered": counts["offered"],
            "bound": counts["bound"],
            "declined": counts["declined"],
            "used": active,
            "free": self.settings.pool_size - active,
            "lease_time": self.settings.lease_time,
            "offer_ttl": self.settings.offer_ttl,
        }

    def list_events(self, limit: int = 100) -> list[dict]:
        limit = max(1, min(int(limit), 500))
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            finally:
                conn.close()
        events = []
        for row in rows:
            try:
                detail = json.loads(row["detail"])
            except (TypeError, ValueError):
                detail = {"raw": row["detail"]}
            events.append(
                {
                    "id": row["id"],
                    "at": iso(row["at"]),
                    "category": row["category"],
                    "message_type": row["message_type"],
                    "xid": f"0x{row['xid']:08x}" if row["xid"] is not None else None,
                    "client_key": row["client_key"],
                    "ip": row["ip"],
                    "detail": detail,
                }
            )
        return events

    def who_had(self, ip: str, at: float) -> OwnershipResult:
        """Which device had `ip` confirmed by this server at the given instant.

        Only intervals created by a committed DHCPACK are consulted; a mere
        reservation (OFFER) or a gap between intervals yields no owner.
        """
        addr = ipaddress.IPv4Address(ip)
        if addr not in self.settings.pool_ips():
            raise ValueError(f"{ip} is outside the configured pool")
        with self._lock:
            conn = self._connect()
            try:
                # An open interval is still capped by the expiry the client was
                # last promised, so asking about a moment after `valid_until`
                # does not attribute the address to the previous holder (the
                # row may simply not have been swept yet).
                row = conn.execute(
                    "SELECT * FROM lease_assignments "
                    "WHERE ip = ? AND started_at <= ? AND valid_until > ? "
                    "AND (effective_end IS NULL OR effective_end > ?) "
                    "ORDER BY started_at DESC LIMIT 1",
                    (ip, at, at, at),
                ).fetchone()
                current = conn.execute(
                    "SELECT client_key, status FROM leases "
                    "WHERE ip = ? AND expires_at > ?",
                    (ip, at),
                ).fetchone()
            finally:
                conn.close()
        status = current["status"] if current is not None else "free"
        return OwnershipResult(
            ip=ip,
            at=at,
            assignment=None if row is None else _row_to_assignment(row),
            live_status=status,
            live_client_key=current["client_key"] if current is not None else None,
        )

    def assignment_history(self, ip: str, limit: int = 200) -> list[dict]:
        limit = max(1, min(int(limit), 1000))
        addr = ipaddress.IPv4Address(ip)
        if addr not in self.settings.pool_ips():
            raise ValueError(f"{ip} is outside the configured pool")
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM lease_assignments WHERE ip = ? "
                    "ORDER BY started_at DESC, id DESC LIMIT ?",
                    (ip, limit),
                ).fetchall()
            finally:
                conn.close()
        return [_row_to_assignment(row).as_dict() for row in rows]

    def new_xid(self) -> int:
        return uuid.uuid4().int & 0xFFFFFFFF

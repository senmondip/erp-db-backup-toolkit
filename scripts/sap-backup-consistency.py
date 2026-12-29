#!/usr/bin/env python3
"""
SAP Backup Consistency Check (sap-backup-consistency)

What it does:
    Verifies SAP-consistent backup ordering across the SAP application tier
    (via `sapcontrol`) and the database tier (IBM Db2 LUW via `db2`/`db2pd` or
    SAP ASE / Sybase via `isql`). Evaluates tier readiness, active/quiesced
    states, logging configuration, backup completion, post-backup log archive
    or transaction dump chains, and cross-tier timestamp/priority ordering for
    `online`, `offline`, and `snapshot` backup modes across `pre`, `post`, and
    `audit` phases.

What it assumes:
    - Executed on a host with network/local access to the SAP instance and
      database CLI tools (`sapcontrol`, plus `db2`/`db2pd` or `isql`).
    - Appropriate OS environment variables are loaded (e.g., `<sid>adm` /
      `db2<sid>` / `syb<sid>` profile) or tool paths/credentials are supplied
      via CLI flags or environment variables.
    - System clocks across SAP application hosts and the database host are
      NTP-synchronized. Timestamps without explicit timezone offsets are
      interpreted in the local timezone of the host running this script.
    - Backup consistency semantics by phase:
        * `pre`   : Validates live pre-conditions immediately before starting a
                    backup/snapshot (e.g., `offline` requires SAP + DB down;
                    `online`/`snapshot` require healthy tiers and archive logs).
        * `post`  : Validates post-backup state (e.g., DB not stuck suspended or
                    pending recovery, recent full backup + post-backup log chain
                    present, and cross-tier ordering satisfied).
        * `audit` : Performs full consistency verification of backup history,
                    log chain, and cross-tier alignment without requiring the
                    system to be stopped right now in `offline` mode.

How to run:
    # Audit an online SAP + Db2 landscape
    sap-backup-consistency --db-type db2 --db-name PRD --sap-nr 00 --mode online

    # Pre-check before taking an offline SAP + Sybase ASE backup
    sap-backup-consistency --db-type sybase --db-name PRD --sybase-server PRD \\
        --db-user sapsa --db-password-file /path/to/secret --sap-nr 00 \\
        --mode offline --phase pre

    # Post-snapshot audit with cross-tier app backup timestamp and JSON output
    sap-backup-consistency --db-type db2 --db-name PRD --sap-nr 00 \\
        --mode snapshot --phase post --app-backup-time 2026-12-29T02:00:00Z --json

Exit codes:
    0 - Consistent (PASS; or WARN without --strict)
    1 - Inconsistent or degraded (FAIL; or WARN with --strict)
    2 - Configuration, missing tool, missing credential, or execution error
"""

import argparse
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
import json
import os
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple


STATUS_PASS = "PASS"
STATUS_WARN = "WARN"
STATUS_FAIL = "FAIL"
STATUS_INFO = "INFO"

VALID_DB_NAME_RE = re.compile(r"^[A-Za-z0-9_@#$]+$")
SAP_NR_RE = re.compile(r"^\d{2}$")
DB2_LOG_NUM_RE = re.compile(r"S(\d+)\.LOG", re.IGNORECASE)


class PrerequisiteError(RuntimeError):
    """Raised when required tools, flags, credentials, or connectivity fail."""


@dataclass
class CheckResult:
    tier: str
    name: str
    status: str
    message: str
    remediation: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SapInstance:
    hostname: str
    instance_nr: str
    start_priority: Optional[float]
    features: List[str]
    dispstatus: str

    @property
    def role(self) -> str:
        feats = set(self.features)
        if feats & {"MESSAGESERVER", "ENQUE", "ENQREP"}:
            return "CENTRAL_SERVICES"
        if feats & {"ABAP", "J2EE", "JEE", "GATEWAY", "ICMAN"}:
            return "APPLICATION"
        if feats & {"DB", "HDB", "SYB", "DB2", "ORA"}:
            return "DATABASE"
        return "OTHER"


@dataclass
class SapProcess:
    name: str
    description: str
    dispstatus: str
    textstatus: str
    starttime: Optional[str] = None
    elapsedtime: Optional[str] = None
    pid: Optional[str] = None


@dataclass
class DbBackupRecord:
    backup_type: str  # e.g., FULL_ONLINE, FULL_OFFLINE, TRAN_LOG, INCREMENTAL
    status: str
    start_time: Optional[datetime]
    end_time: Optional[datetime]
    earliest_log: Optional[str] = None
    current_log: Optional[str] = None
    location: Optional[str] = None


def parse_timestamp(raw: str) -> Optional[datetime]:
    """Parse common ISO-8601, DB2 (YYYYMMDDHHMMSS), and Sybase timestamps."""
    text = raw.strip()
    if not text or text.upper() in {"NULL", "N/A", "-"}:
        return None

    local_tz = datetime.now().astimezone().tzinfo

    # Compact DB2 history format: YYYYMMDDHHMMSS (14 digits) or +sequence (17 digits)
    if re.fullmatch(r"\d{14,17}", text):
        try:
            dt = datetime.strptime(text[:14], "%Y%m%d%H%M%S")
            return dt.replace(tzinfo=local_tz)
        except ValueError:
            return None

    # Handle trailing Z for Python < 3.11 compatibility
    iso_candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=local_tz)
        return dt
    except ValueError:
        pass

    formats = (
        "%Y%m%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%b %d %Y %I:%M%p",
        "%b %d %Y %I:%M:%S%p",
        "%Y.%m.%d %H:%M:%S",
        "%d.%m.%Y %H:%M:%S",
    )
    for fmt in formats:
        try:
            dt = datetime.strptime(text, fmt)
            return dt.replace(tzinfo=local_tz)
        except ValueError:
            continue
    return None


def fmt_dt(dt: Optional[datetime]) -> Optional[str]:
    return dt.isoformat(timespec="seconds") if dt else None


def resolve_executable(name_or_path: str, hint: str) -> str:
    """Resolve an executable via PATH or explicit path; fail clearly if absent."""
    resolved = shutil.which(name_or_path)
    if not resolved:
        raise PrerequisiteError(
            f"Required executable '{name_or_path}' was not found or is not executable. {hint}"
        )
    return resolved


def run_subprocess(
    cmd: List[str],
    timeout: int,
    stdin_text: Optional[str] = None,
    redact_indices: Optional[List[int]] = None,
) -> subprocess.CompletedProcess:
    """Execute a subprocess safely without shell interpolation."""
    safe_cmd = list(cmd)
    if redact_indices:
        for idx in redact_indices:
            if 0 <= idx < len(safe_cmd):
                safe_cmd[idx] = "******"
    try:
        return subprocess.run(
            cmd,
            input=stdin_text,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise PrerequisiteError(f"Executable not found when running {' '.join(safe_cmd)}: {exc}") from exc
    except subprocess.TimeoutExpired as exc:
        raise PrerequisiteError(
            f"Command timed out after {timeout}s: {' '.join(safe_cmd)}"
        ) from exc


def read_password_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            secret = handle.readline().rstrip("\r\n")
    except OSError as exc:
        raise PrerequisiteError(f"Unable to read password file '{path}': {exc}") from exc
    if not secret:
        raise PrerequisiteError(f"Password file '{path}' is empty.")
    return secret


# ---------------------------------------------------------------------------
# SAP Application Tier (sapcontrol)
# ---------------------------------------------------------------------------


def call_sapcontrol(
    sapcontrol_bin: str,
    nr: str,
    function: str,
    host: Optional[str],
    user: Optional[str],
    password: Optional[str],
    timeout: int,
) -> Tuple[int, List[str], Optional[Dict[str, int]], List[Dict[str, str]]]:
    """
    Invoke sapcontrol and defensively parse its header + CSV payload.

    Non-obvious sapcontrol behavior:
        - `-user` takes TWO separate arguments (`<user> <password>`).
        - Exit codes 0 (OK), 3 (all processes running), and 4 (all processes
          stopped) are normal return codes for status queries such as
          GetProcessList; actual failures are signaled by a `FAIL:` status line.
    """
    cmd = [sapcontrol_bin]
    if host:
        cmd.extend(["-host", host])
    cmd.extend(["-nr", nr])
    redact_indices: List[int] = []
    if user is not None:
        if password is None:
            raise PrerequisiteError("SAP control user was specified without a password.")
        cmd.extend(["-user", user, password])
        redact_indices.append(len(cmd) - 1)
    cmd.extend(["-function", function])

    proc = run_subprocess(cmd, timeout=timeout, redact_indices=redact_indices)
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]

    # Check for FAIL: anywhere in early status lines before trusting returncode
    for line in lines:
        if line.startswith("FAIL:"):
            raise PrerequisiteError(f"sapcontrol {function} failed: {line}")

    if proc.returncode not in (0, 3, 4) or "OK" not in lines:
        err_detail = proc.stderr.strip() or "\n".join(lines[:5]) or f"exit code {proc.returncode}"
        raise PrerequisiteError(f"sapcontrol {function} failed: {err_detail}")

    ok_idx = lines.index("OK")
    data_lines = lines[ok_idx + 1 :]
    if not data_lines:
        return proc.returncode, lines, None, []

    headers = [col.strip() for col in data_lines[0].split(",")]
    header_map = {name: idx for idx, name in enumerate(headers)}
    rows: List[Dict[str, str]] = []
    for raw_row in data_lines[1:]:
        parts = [p.strip() for p in raw_row.split(",", maxsplit=len(headers) - 1)]
        if len(parts) < len(headers):
            parts.extend([""] * (len(headers) - len(parts)))
        rows.append({headers[i]: parts[i] for i in range(len(headers))})
    return proc.returncode, lines, header_map, rows


def inspect_sap_tier(args: argparse.Namespace) -> Tuple[List[CheckResult], Dict[str, Any]]:
    checks: List[CheckResult] = []
    sapcontrol_bin = resolve_executable(
        args.sapcontrol_bin,
        "Ensure SAP kernel binaries are in PATH (e.g. run as <sid>adm) or pass --sapcontrol-bin.",
    )

    _, _, _, inst_rows = call_sapcontrol(
        sapcontrol_bin=sapcontrol_bin,
        nr=args.sap_nr,
        function="GetSystemInstanceList",
        host=args.sap_host,
        user=args.sap_user,
        password=args.sap_password,
        timeout=args.command_timeout,
    )

    instances: List[SapInstance] = []
    for row in inst_rows:
        prio_raw = row.get("startPriority", "")
        try:
            prio: Optional[float] = float(prio_raw) if prio_raw else None
        except ValueError:
            prio = None
        features = [f.strip().upper() for f in row.get("features", "").split("|") if f.strip()]
        instances.append(
            SapInstance(
                hostname=row.get("hostname", ""),
                instance_nr=row.get("instanceNr", "").zfill(2),
                start_priority=prio,
                features=features,
                dispstatus=row.get("dispstatus", "UNKNOWN").upper(),
            )
        )

    _, _, _, proc_rows = call_sapcontrol(
        sapcontrol_bin=sapcontrol_bin,
        nr=args.sap_nr,
        function="GetProcessList",
        host=args.sap_host,
        user=args.sap_user,
        password=args.sap_password,
        timeout=args.command_timeout,
    )

    processes = [
        SapProcess(
            name=r.get("name", ""),
            description=r.get("description", ""),
            dispstatus=r.get("dispstatus", "UNKNOWN").upper(),
            textstatus=r.get("textstatus", ""),
            starttime=r.get("starttime") or None,
            elapsedtime=r.get("elapsedtime") or None,
            pid=r.get("pid") or None,
        )
        for r in proc_rows
    ]

    app_instances = [i for i in instances if i.role == "APPLICATION"]
    cs_instances = [i for i in instances if i.role == "CENTRAL_SERVICES"]

    if not instances:
        checks.append(
            CheckResult(
                tier="SAP_APP",
                name="instance_discovery",
                status=STATUS_WARN,
                message="GetSystemInstanceList returned no instances.",
                remediation="Verify SAP instance registration and sapstartsrv connectivity.",
            )
        )

    red_instances = [i for i in instances if i.dispstatus == "RED"]
    yellow_instances = [i for i in instances if i.dispstatus == "YELLOW"]
    green_app = [i for i in app_instances if i.dispstatus == "GREEN"]
    green_cs = [i for i in cs_instances if i.dispstatus == "GREEN"]
    gray_app = [i for i in app_instances if i.dispstatus == "GRAY"]

    if red_instances:
        names = ", ".join(f"{i.hostname}:{i.instance_nr}" for i in red_instances)
        checks.append(
            CheckResult(
                tier="SAP_APP",
                name="instance_health",
                status=STATUS_FAIL,
                message=f"SAP instance(s) in RED state: {names}.",
                remediation="Inspect sapcontrol GetProcessList and work process/server logs before backup.",
            )
        )

    # Evaluate tier state according to backup mode and phase
    if args.mode == "offline":
        running_any = [i for i in instances if i.dispstatus in ("GREEN", "YELLOW")]
        if args.phase == "pre":
            if running_any:
                desc = ", ".join(
                    f"{i.hostname}:{i.instance_nr}({i.role}/{i.dispstatus})" for i in running_any
                )
                checks.append(
                    CheckResult(
                        tier="SAP_APP",
                        name="offline_quiesce",
                        status=STATUS_FAIL,
                        message=f"SAP tier must be stopped before offline backup; active: {desc}.",
                        remediation="Stop application instances (PAS/AAS) first, then Central Services (ASCS/SCS).",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        tier="SAP_APP",
                        name="offline_quiesce",
                        status=STATUS_PASS,
                        message="All discovered SAP instances are stopped (GRAY) for offline backup.",
                    )
                )
        else:
            # In post/audit, SAP may either still be stopped or already restarted cleanly.
            if green_app and not green_cs and cs_instances:
                checks.append(
                    CheckResult(
                        tier="SAP_APP",
                        name="tier_startup_order",
                        status=STATUS_FAIL,
                        message="Application instance(s) GREEN while Central Services (ASCS/SCS) is not GREEN.",
                        remediation="Start Central Services before application servers.",
                    )
                )
            elif running_any:
                checks.append(
                    CheckResult(
                        tier="SAP_APP",
                        name="tier_state",
                        status=STATUS_INFO if not yellow_instances else STATUS_WARN,
                        message=(
                            f"SAP tier is currently online ({len(green_app)} app, {len(green_cs)} CS GREEN)."
                            if not yellow_instances
                            else f"SAP instance(s) in transitional YELLOW state: "
                            f"{', '.join(f'{i.hostname}:{i.instance_nr}' for i in yellow_instances)}."
                        ),
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        tier="SAP_APP",
                        name="tier_state",
                        status=STATUS_PASS,
                        message="SAP tier is cleanly stopped (GRAY).",
                    )
                )
    else:
        # Online or Snapshot mode
        if green_app and cs_instances and not green_cs:
            checks.append(
                CheckResult(
                    tier="SAP_APP",
                    name="tier_startup_order",
                    status=STATUS_FAIL,
                    message="Application instance(s) running without healthy Central Services (ASCS/SCS).",
                    remediation="Ensure ASCS/SCS is GREEN before application servers operate or snapshots run.",
                )
            )
        elif yellow_instances:
            names = ", ".join(f"{i.hostname}:{i.instance_nr}" for i in yellow_instances)
            checks.append(
                CheckResult(
                    tier="SAP_APP",
                    name="instance_health",
                    status=STATUS_FAIL if args.phase == "post" else STATUS_WARN,
                    message=f"SAP instance(s) in YELLOW transitional state: {names}.",
                    remediation="Wait for instance start/stop transition to complete and re-verify.",
                )
            )
        elif not red_instances:
            if args.mode == "online" and gray_app and len(gray_app) == len(app_instances):
                checks.append(
                    CheckResult(
                        tier="SAP_APP",
                        name="instance_health",
                        status=STATUS_WARN,
                        message="All SAP application instances are GRAY while mode is 'online'.",
                        remediation="Confirm whether an offline backup was intended or start the SAP tier.",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        tier="SAP_APP",
                        name="instance_health",
                        status=STATUS_PASS,
                        message=(
                            f"SAP tier consistent ({len(green_cs)} CS GREEN, "
                            f"{len(green_app)} app GREEN, {len(gray_app)} app GRAY)."
                        ),
                    )
                )

    # Validate startPriority ordering: Central Services must not have higher numerical
    # startPriority (later start) than Application instances.
    if cs_instances and app_instances:
        cs_prios = [i.start_priority for i in cs_instances if i.start_priority is not None]
        app_prios = [i.start_priority for i in app_instances if i.start_priority is not None]
        if cs_prios and app_prios and max(cs_prios) >= min(app_prios):
            checks.append(
                CheckResult(
                    tier="SAP_APP",
                    name="start_priority_order",
                    status=STATUS_WARN,
                    message=(
                        f"Central Services startPriority ({max(cs_prios)}) >= Application "
                        f"startPriority ({min(app_prios)}); automated startup/shutdown ordering may race."
                    ),
                    remediation="Set Start_Program/system startPriority lower on ASCS/SCS than on PAS/AAS.",
                )
            )

    # Optional ABAP work-process activity check (only when target instance exposes ABAP and is running)
    wp_summary: Dict[str, int] = {}
    target_inst = next((i for i in instances if i.instance_nr == args.sap_nr), None)
    if (
        target_inst
        and "ABAP" in target_inst.features
        and target_inst.dispstatus in ("GREEN", "YELLOW")
    ):
        try:
            _, _, _, wp_rows = call_sapcontrol(
                sapcontrol_bin=sapcontrol_bin,
                nr=args.sap_nr,
                function="ABAPGetWPTable",
                host=args.sap_host,
                user=args.sap_user,
                password=args.sap_password,
                timeout=args.command_timeout,
            )
            active_upd_btc = 0
            for wp in wp_rows:
                wtype = wp.get("Type", "").upper()
                wstatus = wp.get("Status", "").upper()
                wp_summary[wtype] = wp_summary.get(wtype, 0) + 1
                if wtype in ("UPD", "UP2", "BTC") and wstatus in ("RUN", "HOLD"):
                    active_upd_btc += 1
            if args.mode == "snapshot" and args.phase == "pre" and active_upd_btc > 0:
                checks.append(
                    CheckResult(
                        tier="SAP_APP",
                        name="active_update_batch_wps",
                        status=STATUS_WARN,
                        message=(
                            f"{active_upd_btc} active UPD/UP2/BTC work process(es) detected before snapshot."
                        ),
                        remediation="Quiesce batch/update queues or ensure DB write-suspend brackets the snapshot.",
                    )
                )
        except PrerequisiteError:
            # Non-fatal if ABAPGetWPTable is temporarily unavailable during startup/shutdown
            pass

    meta = {
        "target_instance": args.sap_nr,
        "instances": [asdict(i) for i in instances],
        "target_processes": [asdict(p) for p in processes],
        "abap_work_process_counts": wp_summary,
    }
    return checks, meta


# ---------------------------------------------------------------------------
# IBM Db2 LUW Tier (db2 / db2pd)
# ---------------------------------------------------------------------------


def run_db2_cmd(db2_bin: str, db2_args: List[str], timeout: int) -> subprocess.CompletedProcess:
    return run_subprocess([db2_bin] + db2_args, timeout=timeout)


def parse_db2_cfg(output: str) -> Dict[str, str]:
    cfg: Dict[str, str] = {}
    for line in output.splitlines():
        if "=" not in line:
            continue
        left, right = line.split("=", 1)
        left_clean = left.strip()
        right_clean = right.strip()
        cfg[left_clean] = right_clean
        # Also store parameter short code inside parentheses e.g. (LOGARCHMETH1)
        m = re.search(r"\(([A-Z0-9_]+)\)\s*$", left_clean)
        if m:
            cfg[m.group(1)] = right_clean
    return cfg


def parse_db2_history(output: str, is_archive_log: bool = False) -> List[DbBackupRecord]:
    """
    Parse `db2 list history backup all for <db>` or `db2 list history archive log all for <db>`.

    `db2 list history` emits multi-line blocks separated by dashed lines, with the
    summary line starting with Op (`B` for backup, `X` for archive log).
    """
    records: List[DbBackupRecord] = []
    blocks = re.split(r"-{20,}", output)

    current_op: Optional[Dict[str, str]] = None
    for block in blocks:
        lines = [ln.rstrip() for ln in block.splitlines() if ln.strip()]
        if not lines:
            continue

        # Look for an entry header line: e.g.
        # B  D  20261229010000001   N    D  S0000410.LOG S0000412.LOG
        # X  A  20261229011850001   D    ...
        for ln in lines:
            tokens = ln.split()
            if len(tokens) >= 5 and tokens[0] in ("B", "X") and len(tokens[1]) == 1:
                if current_op:
                    records.append(_finalize_db2_record(current_op, is_archive_log))
                current_op = {
                    "op": tokens[0],
                    "obj": tokens[1],
                    "ts_seq": tokens[2],
                    "type": tokens[3],
                    "dev": tokens[4],
                    "earliest_log": tokens[5] if len(tokens) > 5 else "",
                    "current_log": tokens[6] if len(tokens) > 6 else "",
                    "start_time": "",
                    "end_time": "",
                    "status": "",
                    "location": "",
                }
                continue

            if current_op is not None:
                if ln.strip().startswith("Start Time:"):
                    current_op["start_time"] = ln.split(":", 1)[1].strip()
                elif ln.strip().startswith("End Time:"):
                    current_op["end_time"] = ln.split(":", 1)[1].strip()
                elif ln.strip().startswith("Status:"):
                    current_op["status"] = ln.split(":", 1)[1].strip()
                elif "Location:" in ln:
                    loc_part = ln.split("Location:", 1)[1].strip()
                    current_op["location"] = loc_part

    if current_op:
        records.append(_finalize_db2_record(current_op, is_archive_log))
    return records


def _finalize_db2_record(raw: Dict[str, str], is_archive_log: bool) -> DbBackupRecord:
    if is_archive_log:
        btype = "ARCHIVE_LOG"
    else:
        type_map = {
            "F": "FULL_OFFLINE",
            "N": "FULL_ONLINE",
            "I": "INCREMENTAL_OFFLINE",
            "O": "INCREMENTAL_ONLINE",
            "D": "DELTA_OFFLINE",
            "E": "DELTA_ONLINE",
        }
        btype = f"{type_map.get(raw['type'], raw['type'])}_{raw['obj']}"
        if raw["obj"] == "D" and raw["type"] in type_map:
            btype = type_map[raw["type"]]

    start_dt = parse_timestamp(raw["start_time"] or raw["ts_seq"])
    end_dt = parse_timestamp(raw["end_time"])
    return DbBackupRecord(
        backup_type=btype,
        status=raw["status"] or "UNKNOWN",
        start_time=start_dt,
        end_time=end_dt,
        earliest_log=raw["earliest_log"] or None,
        current_log=raw["current_log"] or None,
        location=raw["location"] or None,
    )


def db2_log_number(log_name: Optional[str]) -> Optional[int]:
    if not log_name:
        return None
    m = DB2_LOG_NUM_RE.search(log_name)
    return int(m.group(1)) if m else None


def inspect_db2_tier(
    args: argparse.Namespace,
) -> Tuple[List[CheckResult], Dict[str, Any], Optional[DbBackupRecord], Optional[DbBackupRecord]]:
    checks: List[CheckResult] = []
    db2_bin = resolve_executable(
        args.db2_bin,
        "Source the Db2 instance profile (db2profile) or pass --db2-bin.",
    )
    db2pd_bin = resolve_executable(
        args.db2pd_bin,
        "Source the Db2 instance profile (db2profile) or pass --db2pd-bin.",
    )

    db_name = args.db_name.upper()
    if not VALID_DB_NAME_RE.match(db_name):
        raise PrerequisiteError(f"Invalid database name '{args.db_name}'.")

    # 1. Active databases check
    active_proc = run_db2_cmd(db2_bin, ["list", "active", "databases"], args.command_timeout)
    active_out = active_proc.stdout + "\n" + active_proc.stderr
    if "SQL1032N" in active_out:
        # Db2 database manager not started
        db_active = False
        active_apps = 0
        instance_up = False
    elif "SQL1611W" in active_out:
        # Monitor returned no data -> instance up, no active DBs
        db_active = False
        active_apps = 0
        instance_up = True
    elif active_proc.returncode != 0:
        raise PrerequisiteError(f"db2 list active databases failed: {active_out.strip()}")
    else:
        instance_up = True
        db_active = False
        active_apps = 0
        in_target_block = False
        for line in active_proc.stdout.splitlines():
            if "Database name" in line and "=" in line:
                in_target_block = line.split("=", 1)[1].strip().upper() == db_name
                if in_target_block:
                    db_active = True
            elif in_target_block and "Applications connected currently" in line and "=" in line:
                try:
                    active_apps = int(line.split("=", 1)[1].strip())
                except ValueError:
                    active_apps = 0

    # 2. DB configuration (works even if DB is deactivated, as long as instance is up;
    # if instance is down in offline pre-check, report cleanly)
    cfg: Dict[str, str] = {}
    if instance_up:
        cfg_proc = run_db2_cmd(db2_bin, ["get", "db", "cfg", "for", db_name], args.command_timeout)
        if cfg_proc.returncode != 0:
            raise PrerequisiteError(
                f"db2 get db cfg for {db_name} failed: {(cfg_proc.stdout + cfg_proc.stderr).strip()}"
            )
        cfg = parse_db2_cfg(cfg_proc.stdout)

    logarchmeth1 = cfg.get("LOGARCHMETH1", "")
    logarchmeth2 = cfg.get("LOGARCHMETH2", "")
    logretain = cfg.get("LOGRETAIN", "")
    backup_pending = cfg.get("Backup pending", "UNKNOWN").upper()
    rollforward_pending = cfg.get("Rollforward pending", "UNKNOWN").upper()
    restore_pending = cfg.get("Restore pending", "UNKNOWN").upper()
    db_consistent = cfg.get("Database is consistent", "UNKNOWN").upper()

    archive_enabled = (
        (bool(logarchmeth1) and logarchmeth1.upper() != "OFF")
        or (bool(logarchmeth2) and logarchmeth2.upper() != "OFF")
        or logretain.upper() == "RECOVERY"
    )

    # 3. Active utilities (BACKUP, RESTORE, LOAD, REORG)
    running_utilities: List[str] = []
    if instance_up:
        util_proc = run_db2_cmd(db2_bin, ["list", "utilities", "show", "detail"], args.command_timeout)
        util_out = util_proc.stdout + "\n" + util_proc.stderr
        if "SQL1611W" not in util_out and util_proc.returncode == 0:
            current_type = None
            current_db = None
            for line in util_proc.stdout.splitlines():
                if "=" in line:
                    k, v = [p.strip() for p in line.split("=", 1)]
                    if k == "Type":
                        current_type = v
                    elif k == "Database Name":
                        current_db = v.upper()
                    elif k == "State" and current_db == db_name and current_type:
                        running_utilities.append(f"{current_type}({v})")

    # 4. Snapshot DB status (detects Write Suspend / Quiesce when DB is active)
    db_status_str = "INACTIVE"
    if db_active:
        snap_proc = run_db2_cmd(
            db2_bin, ["get", "snapshot", "for", "db", "on", db_name], args.command_timeout
        )
        if snap_proc.returncode == 0:
            for line in snap_proc.stdout.splitlines():
                if line.strip().startswith("Database status") and "=" in line:
                    db_status_str = line.split("=", 1)[1].strip()
                    break
        # Also query db2pd -logs for current active log / write suspend evidence
        pd_proc = run_subprocess([db2pd_bin, "-db", db_name, "-logs"], timeout=args.command_timeout)
        if "Write Suspend" in pd_proc.stdout and "Suspend" not in db_status_str:
            db_status_str = f"{db_status_str} (Write Suspend)"

    is_write_suspended = "SUSPEND" in db_status_str.upper() or "QUIESCE" in db_status_str.upper()

    # 5. Evaluate live DB state per mode/phase
    if args.mode == "offline":
        if args.phase == "pre":
            if db_active or active_apps > 0:
                checks.append(
                    CheckResult(
                        tier="DB_DB2",
                        name="offline_db_inactive",
                        status=STATUS_FAIL,
                        message=f"Db2 database {db_name} is active ({active_apps} connected apps) before offline backup.",
                        remediation=f"Stop SAP first, then run 'db2 force applications all' and 'db2 deactivate db {db_name}'.",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        tier="DB_DB2",
                        name="offline_db_inactive",
                        status=STATUS_PASS,
                        message=f"Db2 database {db_name} is inactive (0 active connections).",
                    )
                )
            if db_consistent == "NO":
                checks.append(
                    CheckResult(
                        tier="DB_DB2",
                        name="db_consistency_flag",
                        status=STATUS_FAIL,
                        message=f"Db2 reports 'Database is consistent = NO' for {db_name}.",
                        remediation="Perform clean crash recovery / restart and clean shutdown before offline backup.",
                    )
                )
    else:
        # online or snapshot
        if not instance_up or not db_active:
            checks.append(
                CheckResult(
                    tier="DB_DB2",
                    name="db_active",
                    status=STATUS_FAIL,
                    message=f"Db2 database {db_name} is not active (instance_up={instance_up}).",
                    remediation="Start Db2 instance and activate the database before online/snapshot checks.",
                )
            )
        else:
            checks.append(
                CheckResult(
                    tier="DB_DB2",
                    name="db_active",
                    status=STATUS_PASS,
                    message=f"Db2 database {db_name} is active (status='{db_status_str}', apps={active_apps}).",
                )
            )

        if instance_up:
            if archive_enabled:
                checks.append(
                    CheckResult(
                        tier="DB_DB2",
                        name="archive_logging",
                        status=STATUS_PASS,
                        message=f"Db2 archive logging enabled (LOGARCHMETH1={logarchmeth1}).",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        tier="DB_DB2",
                        name="archive_logging",
                        status=STATUS_FAIL,
                        message="Db2 circular logging in use (LOGARCHMETH1=OFF); rollforward consistency impossible.",
                        remediation="Configure LOGARCHMETH1 (e.g. DISK:/... or VENDOR:...) and take a full offline backup.",
                    )
                )

        if args.mode == "snapshot":
            if is_write_suspended:
                checks.append(
                    CheckResult(
                        tier="DB_DB2",
                        name="write_suspend_state",
                        status=STATUS_FAIL,
                        message=f"Db2 database {db_name} is currently in '{db_status_str}' state.",
                        remediation=f"Resume I/O with 'db2 set write resume for db' if snapshot already finished.",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        tier="DB_DB2",
                        name="write_suspend_state",
                        status=STATUS_PASS,
                        message=f"Db2 database {db_name} is not stuck in write-suspend/quiesce.",
                    )
                )

    if instance_up:
        pending_issues = []
        if backup_pending == "YES":
            pending_issues.append("Backup pending=YES")
        if rollforward_pending not in ("NO", "UNKNOWN"):
            pending_issues.append(f"Rollforward pending={rollforward_pending}")
        if restore_pending == "YES":
            pending_issues.append("Restore pending=YES")

        if pending_issues:
            checks.append(
                CheckResult(
                    tier="DB_DB2",
                    name="pending_states",
                    status=STATUS_FAIL,
                    message=f"Db2 database {db_name} has pending state(s): {', '.join(pending_issues)}.",
                    remediation="Resolve pending backup/restore/rollforward states immediately.",
                )
            )
        else:
            checks.append(
                CheckResult(
                    tier="DB_DB2",
                    name="pending_states",
                    status=STATUS_PASS,
                    message="No Db2 backup/restore/rollforward pending states.",
                )
            )

    if running_utilities:
        sev = STATUS_WARN if args.phase == "pre" else STATUS_INFO
        checks.append(
            CheckResult(
                tier="DB_DB2",
                name="active_utilities",
                status=sev,
                message=f"Active Db2 utilities on {db_name}: {', '.join(running_utilities)}.",
                remediation="Avoid overlapping LOAD/REORG/BACKUP operations during snapshot or backup windows.",
            )
        )

    # 6. Backup & Archive Log History
    latest_full: Optional[DbBackupRecord] = None
    latest_archive: Optional[DbBackupRecord] = None
    if instance_up:
        hist_proc = run_db2_cmd(
            db2_bin, ["list", "history", "backup", "all", "for", db_name], args.command_timeout
        )
        hist_out = hist_proc.stdout + "\n" + hist_proc.stderr
        if hist_proc.returncode != 0 and "SQL2155W" not in hist_out and "Number of matching file entries = 0" not in hist_out:
            raise PrerequisiteError(f"db2 list history backup failed: {hist_out.strip()}")

        backups = parse_db2_history(hist_proc.stdout, is_archive_log=False)
        valid_full = [
            b
            for b in backups
            if b.status.upper() == "A"
            and b.backup_type in ("FULL_ONLINE", "FULL_OFFLINE")
            and b.end_time is not None
        ]
        valid_full.sort(key=lambda b: b.end_time or datetime.min.replace(tzinfo=datetime.now().astimezone().tzinfo))
        if valid_full:
            latest_full = valid_full[-1]

        arch_proc = run_db2_cmd(
            db2_bin, ["list", "history", "archive", "log", "all", "for", db_name], args.command_timeout
        )
        arch_out = arch_proc.stdout + "\n" + arch_proc.stderr
        if arch_proc.returncode == 0:
            archives = [
                a
                for a in parse_db2_history(arch_proc.stdout, is_archive_log=True)
                if a.status.upper() == "A"
            ]
            archives.sort(
                key=lambda a: (
                    db2_log_number(a.earliest_log) or -1,
                    a.end_time or a.start_time or datetime.min.replace(tzinfo=datetime.now().astimezone().tzinfo),
                )
            )
            if archives:
                latest_archive = archives[-1]
        elif "SQL2155W" not in arch_out and "Number of matching file entries = 0" not in arch_out:
            checks.append(
                CheckResult(
                    tier="DB_DB2",
                    name="archive_log_history",
                    status=STATUS_WARN,
                    message=f"Unable to read Db2 archive log history: {arch_out.strip()}",
                )
            )

    meta = {
        "db_name": db_name,
        "instance_up": instance_up,
        "db_active": db_active,
        "active_apps": active_apps,
        "db_status": db_status_str,
        "logarchmeth1": logarchmeth1,
        "backup_pending": backup_pending,
        "rollforward_pending": rollforward_pending,
        "restore_pending": restore_pending,
        "running_utilities": running_utilities,
        "latest_full_backup": _backup_to_dict(latest_full),
        "latest_archive_log": _backup_to_dict(latest_archive),
    }
    return checks, meta, latest_full, latest_archive


# ---------------------------------------------------------------------------
# Sybase / SAP ASE Tier (isql)
# ---------------------------------------------------------------------------


def run_isql(
    isql_bin: str,
    server: str,
    user: str,
    password: str,
    sql: str,
    timeout: int,
    plain_login: bool,
    with_headers: bool = False,
) -> subprocess.CompletedProcess:
    cmd = [isql_bin, "-U", user, "-P", password, "-S", server, "-w", "2048", "-s", "|"]
    if not plain_login:
        cmd.append("-X")
    if not with_headers:
        cmd.append("-b")
    # Password is at index 4 (`-P <password>`)
    return run_subprocess(cmd, timeout=timeout, stdin_text=sql + "\ngo\n", redact_indices=[4])


def parse_isql_pipe_rows(output: str) -> Tuple[List[str], List[List[str]]]:
    """
    Parse pipe-delimited isql output defensively.

    Returns (errors, rows). Sybase `isql -s "|"` appends a trailing `|` to each
    formatted line; remove exactly one trailing `|` so empty final columns are preserved.
    """
    errors: List[str] = []
    rows: List[List[str]] = []
    for raw in output.splitlines():
        line = raw.rstrip("\r\n")
        stripped = line.strip()
        if not stripped:
            continue
        if re.match(r"^(Msg\s+\d+|CT-LIBRARY|DB-LIBRARY|CS-LIBRARY|Open Client)", stripped, re.IGNORECASE):
            errors.append(stripped)
            continue
        if "|" in line:
            trimmed = line[:-1] if line.endswith("|") else line
            rows.append([col.strip() for col in trimmed.split("|")])
    return errors, rows


def parse_isql_table_with_headers(output: str) -> Tuple[List[str], List[Dict[str, str]]]:
    """Parse headered pipe-delimited isql output (used for stored procs like sp_dump_history)."""
    errors: List[str] = []
    lines = [ln.rstrip("\r\n") for ln in output.splitlines() if ln.strip()]
    header_idx: Optional[int] = None
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if re.match(r"^(Msg\s+\d+|CT-LIBRARY|DB-LIBRARY|CS-LIBRARY)", stripped, re.IGNORECASE):
            errors.append(stripped)
            continue
        # Separator line consists of dashes and pipes, e.g. ------|-------|
        if "|" in line and re.fullmatch(r"[-|\s]+", line):
            if idx > 0 and "|" in lines[idx - 1]:
                header_idx = idx - 1
                break

    if header_idx is None:
        return errors, []

    hdr_line = lines[header_idx][:-1] if lines[header_idx].endswith("|") else lines[header_idx]
    headers = [h.strip() for h in hdr_line.split("|")]
    records: List[Dict[str, str]] = []
    for line in lines[header_idx + 2 :]:
        stripped = line.strip()
        if re.match(r"^\(\d+\s+rows?\s+affected\)$", stripped, re.IGNORECASE):
            continue
        if re.match(r"^\(return status\s*=", stripped, re.IGNORECASE):
            continue
        if re.match(r"^(Msg\s+\d+|CT-LIBRARY|DB-LIBRARY)", stripped, re.IGNORECASE):
            errors.append(stripped)
            continue
        if "|" not in line:
            continue
        trimmed = line[:-1] if line.endswith("|") else line
        vals = [v.strip() for v in trimmed.split("|")]
        if len(vals) < len(headers):
            vals.extend([""] * (len(headers) - len(vals)))
        records.append({headers[i]: vals[i] for i in range(len(headers))})
    return errors, records


def parse_sybase_dumphist_file(path: str, db_name: str) -> List[DbBackupRecord]:
    """Parse optional ASE dumphist file (pipe-delimited) for dump history fallback."""
    if not os.path.isfile(path):
        raise PrerequisiteError(f"Sybase dumphist file not found: '{path}'.")
    records: List[DbBackupRecord] = []
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [p.strip() for p in line.split("|")]
            # Standard ASE dumphist fields vary slightly by version; match by DB name & type token
            if len(parts) < 6:
                continue
            if db_name.upper() not in [p.upper() for p in parts[:4]]:
                continue
            joined = " ".join(parts).upper()
            if "TRAN" in joined:
                btype = "TRAN_LOG"
            elif "DATABASE" in joined or "FULL" in joined:
                btype = "FULL_ONLINE"
            else:
                continue
            parsed_dates = [parse_timestamp(p) for p in parts]
            valid_dates = [d for d in parsed_dates if d is not None]
            start_dt = valid_dates[0] if valid_dates else None
            end_dt = valid_dates[-1] if len(valid_dates) > 1 else start_dt
            status = "SUCCESS" if "FAIL" not in joined and "ERROR" not in joined else "FAILED"
            records.append(
                DbBackupRecord(
                    backup_type=btype,
                    status=status,
                    start_time=start_dt,
                    end_time=end_dt,
                )
            )
    return records


def inspect_sybase_tier(
    args: argparse.Namespace,
) -> Tuple[List[CheckResult], Dict[str, Any], Optional[DbBackupRecord], Optional[DbBackupRecord]]:
    checks: List[CheckResult] = []
    isql_bin = resolve_executable(
        args.isql_bin,
        "Source the Sybase environment (SYBASE.sh) or pass --isql-bin.",
    )

    if not args.sybase_server:
        raise PrerequisiteError("Missing Sybase server name (--sybase-server or DSQUERY env var).")
    if not args.db_user:
        raise PrerequisiteError("Missing Sybase user (--db-user or SAP_DB_USER env var).")
    if not args.db_password:
        raise PrerequisiteError(
            "Missing Sybase password (--db-password, --db-password-file, or SAP_DB_PASSWORD env var)."
        )

    db_name = args.db_name
    if not VALID_DB_NAME_RE.match(db_name):
        raise PrerequisiteError(f"Invalid database name '{db_name}'.")

    # 1. Query master..sysdatabases (Sybase ASE portable CONVERT style 112 + 108)
    sql_db = f"""
SET NOCOUNT ON
SELECT name,
       status,
       status2,
       CONVERT(VARCHAR(10), crdate, 112) + ' ' + CONVERT(VARCHAR(8), crdate, 108),
       CONVERT(VARCHAR(10), dumptrdate, 112) + ' ' + CONVERT(VARCHAR(8), dumptrdate, 108)
FROM master..sysdatabases
WHERE name = '{db_name}'
"""
    db_proc = run_isql(
        isql_bin,
        args.sybase_server,
        args.db_user,
        args.db_password,
        sql_db,
        args.command_timeout,
        args.sybase_plain_login,
        with_headers=False,
    )
    combined_out = db_proc.stdout + "\n" + db_proc.stderr
    errs, rows = parse_isql_pipe_rows(combined_out)

    # Distinguish intentional ASE shutdown (offline pre-check) from auth/config error
    if any("Login failed" in e or "4002" in e for e in errs) or "Login failed" in combined_out:
        raise PrerequisiteError(f"Sybase login failed for user '{args.db_user}' on '{args.sybase_server}'.")

    connect_failed = db_proc.returncode != 0 or any(
        "ct_connect" in e.lower() or "unable to connect" in e.lower() for e in errs
    )
    if connect_failed and not rows:
        if args.mode == "offline" and args.phase == "pre":
            checks.append(
                CheckResult(
                    tier="DB_SYBASE",
                    name="offline_db_stopped",
                    status=STATUS_PASS,
                    message=f"SAP ASE server '{args.sybase_server}' is stopped/unreachable for offline backup.",
                )
            )
            return checks, {"server": args.sybase_server, "db_name": db_name, "server_reachable": False}, None, None
        raise PrerequisiteError(
            f"Unable to connect to SAP ASE server '{args.sybase_server}': {'; '.join(errs) or combined_out.strip()}"
        )

    if errs:
        raise PrerequisiteError(f"Sybase query error on '{args.sybase_server}': {'; '.join(errs)}")
    if not rows:
        raise PrerequisiteError(f"Database '{db_name}' was not found on SAP ASE server '{args.sybase_server}'.")

    row = rows[0]
    if len(row) < 5:
        raise PrerequisiteError(f"Unexpected sysdatabases row format: {row}")

    status_int = int(row[1])
    status2_int = int(row[2])
    dumptrdate = parse_timestamp(row[4])

    trunc_log_on_chkpt = bool(status_int & 8)
    select_into_bulk = bool(status_int & 4)

    # 2. sp_helpdb gives authoritative human-readable status strings across ASE versions
    helpdb_proc = run_isql(
        isql_bin,
        args.sybase_server,
        args.db_user,
        args.db_password,
        f"EXEC sp_helpdb '{db_name}'",
        args.command_timeout,
        args.sybase_plain_login,
        with_headers=True,
    )
    helpdb_text = (helpdb_proc.stdout + "\n" + helpdb_proc.stderr).lower()
    is_offline_db = "offline" in helpdb_text
    is_quiesced = "quiesce" in helpdb_text
    is_not_recovered = "not recovered" in helpdb_text or "suspect" in helpdb_text

    # 3. Active processes & in-flight dump/quiesce/load operations
    sql_procs = f"""
SET NOCOUNT ON
SELECT spid,
       status,
       cmd,
       ISNULL(program_name, ''),
       ISNULL(hostname, '')
FROM master..sysprocesses
WHERE dbid = DB_ID('{db_name}')
  AND spid != @@spid
"""
    p_proc = run_isql(
        isql_bin,
        args.sybase_server,
        args.db_user,
        args.db_password,
        sql_procs,
        args.command_timeout,
        args.sybase_plain_login,
        with_headers=False,
    )
    p_errs, p_rows = parse_isql_pipe_rows(p_proc.stdout + "\n" + p_proc.stderr)
    active_conns = []
    inflight_ops = []
    if not p_errs:
        for pr in p_rows:
            if len(pr) >= 5:
                cmd_str = pr[2].upper()
                active_conns.append({"spid": pr[0], "status": pr[1], "cmd": pr[2], "program": pr[3], "host": pr[4]})
                if any(k in cmd_str for k in ("DUMP ", "LOAD ", "QUIESCE")):
                    inflight_ops.append(f"spid={pr[0]}({pr[2]})")

    if args.mode == "offline":
        if args.phase == "pre":
            if active_conns or not is_offline_db:
                checks.append(
                    CheckResult(
                        tier="DB_SYBASE",
                        name="offline_db_inactive",
                        status=STATUS_FAIL,
                        message=(
                            f"ASE database '{db_name}' still has {len(active_conns)} active connection(s) "
                            f"(offline_flag={is_offline_db}) before offline backup."
                        ),
                        remediation="Stop SAP instances and shut down SAP ASE (or take database offline) before backup.",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        tier="DB_SYBASE",
                        name="offline_db_inactive",
                        status=STATUS_PASS,
                        message=f"ASE database '{db_name}' is offline with 0 active connections.",
                    )
                )
    else:
        if is_offline_db or is_not_recovered:
            checks.append(
                CheckResult(
                    tier="DB_SYBASE",
                    name="db_online",
                    status=STATUS_FAIL,
                    message=f"ASE database '{db_name}' is not cleanly online (offline={is_offline_db}, suspect/not_recovered={is_not_recovered}).",
                    remediation="Bring database online and verify recovery before online/snapshot backup.",
                )
            )
        else:
            checks.append(
                CheckResult(
                    tier="DB_SYBASE",
                    name="db_online",
                    status=STATUS_PASS,
                    message=f"ASE database '{db_name}' is online ({len(active_conns)} connected session(s)).",
                )
            )

        if trunc_log_on_chkpt:
            checks.append(
                CheckResult(
                    tier="DB_SYBASE",
                    name="transaction_logging",
                    status=STATUS_FAIL,
                    message=f"'trunc log on chkpt' is enabled on '{db_name}'; transaction log dumps are disabled.",
                    remediation=f"Disable with 'sp_dboption {db_name}, \"trunc log on chkpt\", false' and run a full DUMP DATABASE.",
                )
            )
        else:
            checks.append(
                CheckResult(
                    tier="DB_SYBASE",
                    name="transaction_logging",
                    status=STATUS_PASS,
                    message=f"'trunc log on chkpt' is disabled on '{db_name}' (point-in-time log dumps supported).",
                )
            )

        if select_into_bulk:
            checks.append(
                CheckResult(
                    tier="DB_SYBASE",
                    name="bulk_logging_flag",
                    status=STATUS_WARN,
                    message=f"'select into/bulkcopy/pllsort' is enabled on '{db_name}'; unlogged operations require a full DUMP DATABASE before DUMP TRANSACTION.",
                )
            )

        if args.mode == "snapshot":
            if is_quiesced:
                checks.append(
                    CheckResult(
                        tier="DB_SYBASE",
                        name="quiesce_state",
                        status=STATUS_FAIL,
                        message=f"ASE database '{db_name}' is currently in QUIESCED state.",
                        remediation="Execute 'QUIESCE DATABASE <tag> RELEASE' if storage snapshot has completed.",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        tier="DB_SYBASE",
                        name="quiesce_state",
                        status=STATUS_PASS,
                        message=f"ASE database '{db_name}' is not stuck in QUIESCED state.",
                    )
                )

    if inflight_ops:
        checks.append(
            CheckResult(
                tier="DB_SYBASE",
                name="inflight_dump_ops",
                status=STATUS_WARN if args.phase == "pre" else STATUS_INFO,
                message=f"In-flight ASE dump/load/quiesce operations on '{db_name}': {', '.join(inflight_ops)}.",
            )
        )

    # 4. Dump history via sp_dump_history (ASE 15.7 SP100+ / 16.0) with optional dumphist fallback
    dump_records: List[DbBackupRecord] = []
    dh_proc = run_isql(
        isql_bin,
        args.sybase_server,
        args.db_user,
        args.db_password,
        f"EXEC sp_dump_history @operation = 'list', @name = '{db_name}'",
        args.command_timeout,
        args.sybase_plain_login,
        with_headers=True,
    )
    dh_errs, dh_rows = parse_isql_table_with_headers(dh_proc.stdout + "\n" + dh_proc.stderr)
    if dh_rows:
        for rec in dh_rows:
            rec_db = rec.get("Name") or rec.get("Database") or db_name
            if rec_db.lower() != db_name.lower():
                continue
            raw_type = (rec.get("Type") or rec.get("Operation") or "").upper()
            if "TRAN" in raw_type:
                btype = "TRAN_LOG"
            elif "DATABASE" in raw_type or "DB" == raw_type:
                btype = "FULL_ONLINE"
            else:
                continue
            raw_status = (rec.get("Status") or "UNKNOWN").upper()
            start_dt = parse_timestamp(rec.get("StartTime") or rec.get("Start Time") or "")
            end_dt = parse_timestamp(rec.get("EndTime") or rec.get("End Time") or "")
            dump_records.append(
                DbBackupRecord(
                    backup_type=btype,
                    status=raw_status,
                    start_time=start_dt,
                    end_time=end_dt,
                    location=rec.get("Path") or rec.get("DumpFile") or None,
                )
            )
    elif args.sybase_dumphist_file:
        dump_records = parse_sybase_dumphist_file(args.sybase_dumphist_file, db_name)
    elif dh_errs:
        checks.append(
            CheckResult(
                tier="DB_SYBASE",
                name="dump_history_source",
                status=STATUS_WARN,
                message=f"sp_dump_history unavailable ({'; '.join(dh_errs)}); limited to sysdatabases.dumptrdate.",
                remediation="Enable 'sp_configure \"enable dump history\", 1' or pass --sybase-dumphist-file.",
            )
        )

    def is_syb_success(s: str) -> bool:
        su = s.upper()
        return any(tok in su for tok in ("SUCCESS", "COMPLET", "OK"))

    valid_full = [
        r for r in dump_records if r.backup_type == "FULL_ONLINE" and is_syb_success(r.status) and r.end_time
    ]
    valid_tran = [
        r for r in dump_records if r.backup_type == "TRAN_LOG" and is_syb_success(r.status) and r.end_time
    ]
    valid_full.sort(key=lambda r: r.end_time or datetime.min.replace(tzinfo=datetime.now().astimezone().tzinfo))
    valid_tran.sort(key=lambda r: r.end_time or datetime.min.replace(tzinfo=datetime.now().astimezone().tzinfo))

    latest_full = valid_full[-1] if valid_full else None
    latest_tran = valid_tran[-1] if valid_tran else None

    # Fallback synthetic tran record from sysdatabases.dumptrdate when dump history is empty
    if latest_tran is None and dumptrdate is not None:
        latest_tran = DbBackupRecord(
            backup_type="TRAN_LOG",
            status="SYSDATABASES_DUMPTRDATE",
            start_time=dumptrdate,
            end_time=dumptrdate,
        )

    meta = {
        "server": args.sybase_server,
        "db_name": db_name,
        "server_reachable": True,
        "status_bits": status_int,
        "status2_bits": status2_int,
        "trunc_log_on_chkpt": trunc_log_on_chkpt,
        "select_into_bulkcopy": select_into_bulk,
        "is_offline": is_offline_db,
        "is_quiesced": is_quiesced,
        "active_connections": len(active_conns),
        "inflight_ops": inflight_ops,
        "dumptrdate": fmt_dt(dumptrdate),
        "latest_full_dump": _backup_to_dict(latest_full),
        "latest_tran_dump": _backup_to_dict(latest_tran),
    }
    return checks, meta, latest_full, latest_tran


def _backup_to_dict(rec: Optional[DbBackupRecord]) -> Optional[Dict[str, Any]]:
    if rec is None:
        return None
    return {
        "backup_type": rec.backup_type,
        "status": rec.status,
        "start_time": fmt_dt(rec.start_time),
        "end_time": fmt_dt(rec.end_time),
        "earliest_log": rec.earliest_log,
        "current_log": rec.current_log,
        "location": rec.location,
    }


# ---------------------------------------------------------------------------
# Cross-Tier Backup Ordering Verification
# ---------------------------------------------------------------------------


def evaluate_cross_tier_ordering(
    args: argparse.Namespace,
    latest_full: Optional[DbBackupRecord],
    latest_log: Optional[DbBackupRecord],
    app_backup_dt: Optional[datetime],
) -> List[CheckResult]:
    checks: List[CheckResult] = []
    now = datetime.now().astimezone()

    # In pre phase, historical backups may not yet exist for the current window;
    # still check if any full backup exists as a baseline, but do not fail strictly
    # on age unless in post/audit.
    if args.phase == "pre":
        if latest_full and latest_full.end_time:
            age_h = (now - latest_full.end_time).total_seconds() / 3600.0
            checks.append(
                CheckResult(
                    tier="ORDERING",
                    name="baseline_full_backup",
                    status=STATUS_INFO,
                    message=f"Latest prior full backup ({latest_full.backup_type}) ended {age_h:.1f}h ago at {fmt_dt(latest_full.end_time)}.",
                )
            )
        else:
            checks.append(
                CheckResult(
                    tier="ORDERING",
                    name="baseline_full_backup",
                    status=STATUS_INFO,
                    message="No prior full backup entry found in history (pre-backup check).",
                )
            )
        return checks

    # Post / Audit phase checks
    if latest_full is None or latest_full.end_time is None:
        checks.append(
            CheckResult(
                tier="ORDERING",
                name="full_backup_present",
                status=STATUS_FAIL,
                message="No completed full database backup found in backup history.",
                remediation="Execute a full database backup and re-run consistency verification.",
            )
        )
        return checks

    # 1. Mode-vs-backup-type consistency (DB2 distinguishes FULL_OFFLINE vs FULL_ONLINE)
    if args.db_type == "db2":
        if args.mode == "offline" and latest_full.backup_type != "FULL_OFFLINE":
            checks.append(
                CheckResult(
                    tier="ORDERING",
                    name="backup_type_matches_mode",
                    status=STATUS_FAIL,
                    message=(
                        f"Mode is 'offline' but latest full Db2 backup is '{latest_full.backup_type}' "
                        f"(ended {fmt_dt(latest_full.end_time)})."
                    ),
                    remediation="Run an offline Db2 full backup after stopping the SAP tier, or audit with --mode online.",
                )
            )
        elif args.mode == "online" and latest_full.backup_type == "FULL_OFFLINE":
            checks.append(
                CheckResult(
                    tier="ORDERING",
                    name="backup_type_matches_mode",
                    status=STATUS_INFO,
                    message=f"Latest full Db2 backup is offline ({fmt_dt(latest_full.end_time)}); valid baseline for online logs.",
                )
            )

    # 2. Full backup freshness
    age_hours = (now - latest_full.end_time).total_seconds() / 3600.0
    if age_hours > args.max_backup_age_hours:
        checks.append(
            CheckResult(
                tier="ORDERING",
                name="full_backup_freshness",
                status=STATUS_FAIL,
                message=(
                    f"Latest full backup is {age_hours:.2f}h old (ended {fmt_dt(latest_full.end_time)}), "
                    f"exceeding --max-backup-age-hours={args.max_backup_age_hours}."
                ),
                remediation="Trigger a fresh full backup within the RPO/retention window.",
            )
        )
    else:
        checks.append(
            CheckResult(
                tier="ORDERING",
                name="full_backup_freshness",
                status=STATUS_PASS,
                message=(
                    f"Latest full backup ({latest_full.backup_type}) completed {age_hours:.2f}h ago "
                    f"at {fmt_dt(latest_full.end_time)}."
                ),
            )
        )

    # 3. Post-backup log chain ordering (critical for online / snapshot consistency)
    if args.mode in ("online", "snapshot") or latest_full.backup_type == "FULL_ONLINE":
        if args.db_type == "db2":
            req_log_num = db2_log_number(latest_full.current_log)
            arch_log_num = db2_log_number(latest_log.earliest_log if latest_log else None)
            if latest_log is None or arch_log_num is None:
                checks.append(
                    CheckResult(
                        tier="ORDERING",
                        name="post_backup_log_chain",
                        status=STATUS_FAIL,
                        message=(
                            f"No archived Db2 log entries found to cover full backup end log "
                            f"({latest_full.current_log or 'unknown'})."
                        ),
                        remediation="Verify LOGARCHMETH1 archival succeeds ('db2 archive log for db <DB>').",
                    )
                )
            elif req_log_num is not None and arch_log_num < req_log_num:
                checks.append(
                    CheckResult(
                        tier="ORDERING",
                        name="post_backup_log_chain",
                        status=STATUS_FAIL,
                        message=(
                            f"Latest archived log ({latest_log.earliest_log}) precedes full backup end log "
                            f"({latest_full.current_log}); rollforward consistency gap exists."
                        ),
                        remediation="Archive active logs ('db2 archive log for db <DB>') and verify archive destination.",
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        tier="ORDERING",
                        name="post_backup_log_chain",
                        status=STATUS_PASS,
                        message=(
                            f"Db2 archived log chain ({latest_log.earliest_log}) covers full backup end log "
                            f"({latest_full.current_log})."
                        ),
                    )
                )
        else:
            # Sybase ASE: DUMP TRANSACTION must succeed after DUMP DATABASE completion
            if latest_log is None or latest_log.end_time is None:
                checks.append(
                    CheckResult(
                        tier="ORDERING",
                        name="post_backup_log_chain",
                        status=STATUS_FAIL,
                        message="No successful Sybase transaction log dump found after full DUMP DATABASE.",
                        remediation="Run 'DUMP TRANSACTION <DB> TO ...' after full DUMP DATABASE completion.",
                    )
                )
            elif latest_log.end_time < latest_full.end_time:
                checks.append(
                    CheckResult(
                        tier="ORDERING",
                        name="post_backup_log_chain",
                        status=STATUS_FAIL,
                        message=(
                            f"Latest Sybase transaction log dump ({fmt_dt(latest_log.end_time)}) is older than "
                            f"the latest full DUMP DATABASE ({fmt_dt(latest_full.end_time)})."
                        ),
                        remediation="Schedule DUMP TRANSACTION after DUMP DATABASE to close the recovery window.",
                    )
                )
            else:
                log_age_h = (now - latest_log.end_time).total_seconds() / 3600.0
                if args.max_log_lag_hours > 0 and log_age_h > args.max_log_lag_hours:
                    checks.append(
                        CheckResult(
                            tier="ORDERING",
                            name="post_backup_log_chain",
                            status=STATUS_WARN,
                            message=(
                                f"Latest Sybase transaction log dump ({fmt_dt(latest_log.end_time)}) is "
                                f"{log_age_h:.2f}h old (> --max-log-lag-hours={args.max_log_lag_hours})."
                            ),
                            remediation="Run DUMP TRANSACTION to minimize data loss exposure.",
                        )
                    )
                else:
                    checks.append(
                        CheckResult(
                            tier="ORDERING",
                            name="post_backup_log_chain",
                            status=STATUS_PASS,
                            message=(
                                f"Sybase transaction log dump ({fmt_dt(latest_log.end_time)}) follows "
                                f"full DUMP DATABASE ({fmt_dt(latest_full.end_time)})."
                            ),
                        )
                    )

    # 4. Cross-tier timestamp ordering against --app-backup-time
    if app_backup_dt is not None:
        db_start = latest_full.start_time or latest_full.end_time
        db_end = latest_full.end_time
        skew = timedelta(seconds=args.max_tier_skew_seconds)

        if args.mode == "offline":
            # App tier must be backed up / stopped before or within allowed skew of DB backup start
            if db_start and app_backup_dt <= (db_start + skew):
                checks.append(
                    CheckResult(
                        tier="ORDERING",
                        name="cross_tier_backup_order",
                        status=STATUS_PASS,
                        message=(
                            f"Offline ordering verified: app backup/quiesce ({fmt_dt(app_backup_dt)}) "
                            f"precedes/aligns with DB backup start ({fmt_dt(db_start)})."
                        ),
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        tier="ORDERING",
                        name="cross_tier_backup_order",
                        status=STATUS_FAIL,
                        message=(
                            f"Offline ordering violation: app backup time ({fmt_dt(app_backup_dt)}) is after "
                            f"DB backup start ({fmt_dt(db_start)}) by more than {args.max_tier_skew_seconds}s."
                        ),
                        remediation="Quiesce/backup SAP application tier before starting offline database backup.",
                    )
                )
        elif args.mode == "snapshot":
            # Storage snapshot across app + DB must occur within skew window
            delta_s = abs((db_end - app_backup_dt).total_seconds())
            if delta_s <= args.max_tier_skew_seconds:
                checks.append(
                    CheckResult(
                        tier="ORDERING",
                        name="cross_tier_backup_order",
                        status=STATUS_PASS,
                        message=(
                            f"Snapshot alignment verified: DB snapshot ({fmt_dt(db_end)}) and app snapshot "
                            f"({fmt_dt(app_backup_dt)}) differ by {delta_s:.0f}s (<= {args.max_tier_skew_seconds}s)."
                        ),
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        tier="ORDERING",
                        name="cross_tier_backup_order",
                        status=STATUS_FAIL,
                        message=(
                            f"Snapshot skew too large: DB ({fmt_dt(db_end)}) vs app ({fmt_dt(app_backup_dt)}) "
                            f"differ by {delta_s:.0f}s (> {args.max_tier_skew_seconds}s)."
                        ),
                        remediation="Coordinate app and DB snapshots within a single consistency group / quiesce window.",
                    )
                )
        else:
            # Online mode: DB backup + post-backup log chain must cover past app_backup_dt
            consistency_end = (latest_log.end_time if latest_log and latest_log.end_time else None) or db_end
            if consistency_end >= app_backup_dt:
                checks.append(
                    CheckResult(
                        tier="ORDERING",
                        name="cross_tier_backup_order",
                        status=STATUS_PASS,
                        message=(
                            f"Online ordering verified: DB recovery point ({fmt_dt(consistency_end)}) "
                            f"extends at/past app-tier backup ({fmt_dt(app_backup_dt)})."
                        ),
                    )
                )
            else:
                checks.append(
                    CheckResult(
                        tier="ORDERING",
                        name="cross_tier_backup_order",
                        status=STATUS_FAIL,
                        message=(
                            f"Online ordering gap: DB recovery point ({fmt_dt(consistency_end)}) ends before "
                            f"app-tier backup ({fmt_dt(app_backup_dt)})."
                        ),
                        remediation="Archive Db2 logs / run Sybase DUMP TRANSACTION after the app-tier backup completes.",
                    )
                )

    return checks


# ---------------------------------------------------------------------------
# CLI & Reporting
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sap-backup-consistency",
        description="Verify SAP-consistent backup ordering across SAP application and DB2/Sybase database tiers.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    # Core target options
    parser.add_argument(
        "--sid",
        default=os.environ.get("SAPSYSTEMNAME") or os.environ.get("SAP_SID"),
        help="SAP System ID (env: SAPSYSTEMNAME or SAP_SID).",
    )
    parser.add_argument(
        "--db-type",
        choices=("db2", "sybase"),
        default=(os.environ.get("SAP_DB_TYPE") or "").lower() or None,
        required=not bool(os.environ.get("SAP_DB_TYPE")),
        help="Database platform: 'db2' (IBM Db2 LUW) or 'sybase' (SAP ASE) (env: SAP_DB_TYPE).",
    )
    parser.add_argument(
        "--db-name",
        default=os.environ.get("SAP_DB_NAME") or os.environ.get("DB2DBDFT"),
        help="Database name (env: SAP_DB_NAME or DB2DBDFT).",
    )
    parser.add_argument(
        "--mode",
        choices=("online", "offline", "snapshot"),
        default=(os.environ.get("SAP_BACKUP_MODE") or "online").lower(),
        help="Backup strategy to validate (env: SAP_BACKUP_MODE).",
    )
    parser.add_argument(
        "--phase",
        choices=("pre", "post", "audit"),
        default=(os.environ.get("SAP_BACKUP_PHASE") or "audit").lower(),
        help="Execution phase: pre (before backup), post (after backup), or audit (env: SAP_BACKUP_PHASE).",
    )

    # SAP application tier options
    sap_grp = parser.add_argument_group("SAP Application Tier (sapcontrol)")
    sap_grp.add_argument(
        "--sap-nr",
        default=os.environ.get("SAP_INSTANCE_NR") or os.environ.get("SAP_NR"),
        help="2-digit SAP instance number, e.g. 00 (env: SAP_INSTANCE_NR or SAP_NR).",
    )
    sap_grp.add_argument(
        "--sap-host",
        default=os.environ.get("SAP_HOST"),
        help="SAP instance hostname; omit for local host (env: SAP_HOST).",
    )
    sap_grp.add_argument(
        "--sap-user",
        default=os.environ.get("SAP_CONTROL_USER"),
        help="Optional sapcontrol username if not using local trusted OS pipe (env: SAP_CONTROL_USER).",
    )
    sap_grp.add_argument(
        "--sap-password",
        default=os.environ.get("SAP_CONTROL_PASSWORD"),
        help="sapcontrol password when --sap-user is set (env: SAP_CONTROL_PASSWORD).",
    )
    sap_grp.add_argument(
        "--sap-password-file",
        default=os.environ.get("SAP_CONTROL_PASSWORD_FILE"),
        help="Path to file containing sapcontrol password (env: SAP_CONTROL_PASSWORD_FILE).",
    )
    sap_grp.add_argument(
        "--sapcontrol-bin",
        default=os.environ.get("SAPCONTROL_BIN", "sapcontrol"),
        help="Path or executable name for sapcontrol (env: SAPCONTROL_BIN).",
    )
    sap_grp.add_argument(
        "--app-backup-time",
        default=os.environ.get("SAP_APP_BACKUP_TIME"),
        help="Optional ISO-8601 timestamp of SAP app-tier backup/quiesce for cross-tier ordering checks.",
    )

    # DB2 options
    db2_grp = parser.add_argument_group("IBM Db2 LUW Options")
    db2_grp.add_argument(
        "--db2-bin",
        default=os.environ.get("DB2_BIN", "db2"),
        help="Path or executable name for db2 CLP (env: DB2_BIN).",
    )
    db2_grp.add_argument(
        "--db2pd-bin",
        default=os.environ.get("DB2PD_BIN", "db2pd"),
        help="Path or executable name for db2pd (env: DB2PD_BIN).",
    )

    # Sybase / SAP ASE options
    syb_grp = parser.add_argument_group("SAP ASE (Sybase) Options")
    syb_grp.add_argument(
        "--sybase-server",
        default=os.environ.get("DSQUERY"),
        help="SAP ASE server name (env: DSQUERY).",
    )
    syb_grp.add_argument(
        "--db-user",
        default=os.environ.get("SAP_DB_USER"),
        help="Database login name for Sybase isql (env: SAP_DB_USER).",
    )
    syb_grp.add_argument(
        "--db-password",
        default=os.environ.get("SAP_DB_PASSWORD"),
        help="Database password for Sybase isql (env: SAP_DB_PASSWORD).",
    )
    syb_grp.add_argument(
        "--db-password-file",
        default=os.environ.get("SAP_DB_PASSWORD_FILE"),
        help="Path to file containing Sybase password (env: SAP_DB_PASSWORD_FILE).",
    )
    syb_grp.add_argument(
        "--isql-bin",
        default=os.environ.get("SYBASE_ISQL_BIN", "isql"),
        help="Path or executable name for Sybase isql (env: SYBASE_ISQL_BIN).",
    )
    syb_grp.add_argument(
        "--sybase-plain-login",
        action="store_true",
        help="Disable isql -X encrypted password negotiation if connecting to legacy ASE.",
    )
    syb_grp.add_argument(
        "--sybase-dumphist-file",
        default=os.environ.get("SYBASE_DUMPHIST_FILE"),
        help="Optional fallback path to ASE dumphist file when sp_dump_history is disabled.",
    )

    # Thresholds & output
    cfg_grp = parser.add_argument_group("Thresholds & Output")
    cfg_grp.add_argument(
        "--max-backup-age-hours",
        type=float,
        default=float(os.environ.get("SAP_MAX_BACKUP_AGE_HOURS", "24.0")),
        help="Max allowed age in hours of latest full backup (env: SAP_MAX_BACKUP_AGE_HOURS).",
    )
    cfg_grp.add_argument(
        "--max-log-lag-hours",
        type=float,
        default=float(os.environ.get("SAP_MAX_LOG_LAG_HOURS", "4.0")),
        help="Max allowed age in hours of latest post-backup log dump; 0 disables (env: SAP_MAX_LOG_LAG_HOURS).",
    )
    cfg_grp.add_argument(
        "--max-tier-skew-seconds",
        type=int,
        default=int(os.environ.get("SAP_MAX_TIER_SKEW_SECONDS", "300")),
        help="Allowed clock/window skew in seconds when --app-backup-time is supplied.",
    )
    cfg_grp.add_argument(
        "--command-timeout",
        type=int,
        default=int(os.environ.get("SAP_CMD_TIMEOUT", "30")),
        help="Subprocess timeout in seconds (env: SAP_CMD_TIMEOUT).",
    )
    cfg_grp.add_argument(
        "--strict",
        action="store_true",
        help="Treat WARN checks as failures (exit code 1).",
    )
    cfg_grp.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report to stdout.",
    )
    return parser


def validate_args(args: argparse.Namespace) -> Optional[datetime]:
    if not args.db_name:
        raise PrerequisiteError("Missing database name (--db-name, SAP_DB_NAME, or DB2DBDFT).")
    if not args.sap_nr:
        raise PrerequisiteError("Missing SAP instance number (--sap-nr, SAP_INSTANCE_NR, or SAP_NR).")
    if not SAP_NR_RE.match(args.sap_nr):
        raise PrerequisiteError(f"Invalid SAP instance number '{args.sap_nr}'; expected 2 digits (e.g. 00).")

    if args.sap_password_file and not args.sap_password:
        args.sap_password = read_password_file(args.sap_password_file)
    if args.db_password_file and not args.db_password:
        args.db_password = read_password_file(args.db_password_file)

    if args.sap_user and not args.sap_password:
        raise PrerequisiteError(
            "SAP control user specified without password (--sap-password, --sap-password-file, or SAP_CONTROL_PASSWORD)."
        )

    app_backup_dt: Optional[datetime] = None
    if args.app_backup_time:
        app_backup_dt = parse_timestamp(args.app_backup_time)
        if app_backup_dt is None:
            raise PrerequisiteError(
                f"Unable to parse --app-backup-time '{args.app_backup_time}'; use ISO-8601 (e.g. 2026-12-29T02:00:00Z)."
            )
    return app_backup_dt


def overall_status(checks: List[CheckResult], strict: bool) -> str:
    statuses = {c.status for c in checks}
    if STATUS_FAIL in statuses:
        return STATUS_FAIL
    if STATUS_WARN in statuses:
        return STATUS_FAIL if strict else STATUS_WARN
    return STATUS_PASS


def print_human_report(report: Dict[str, Any]) -> None:
    print(f"SAP Backup Consistency Check [{report['overall_status']}]")
    print(
        f"  SID={report['sid'] or 'N/A'}  DB={report['db_type'].upper()}/{report['db_name']}  "
        f"Mode={report['mode']}  Phase={report['phase']}  Time={report['checked_at']}"
    )
    print("-" * 78)
    for chk in report["checks"]:
        print(f"[{chk['status']:4s}] {chk['tier']:8s} | {chk['name']}: {chk['message']}")
        if chk.get("remediation"):
            print(f"       Action: {chk['remediation']}")
    print("-" * 78)
    summary = report["summary"]
    print(
        f"Summary: PASS={summary['PASS']} WARN={summary['WARN']} "
        f"FAIL={summary['FAIL']} INFO={summary['INFO']}"
    )


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    checked_at = datetime.now().astimezone().isoformat(timespec="seconds")

    try:
        app_backup_dt = validate_args(args)
        sap_checks, sap_meta = inspect_sap_tier(args)

        if args.db_type == "db2":
            db_checks, db_meta, latest_full, latest_log = inspect_db2_tier(args)
        else:
            db_checks, db_meta, latest_full, latest_log = inspect_sybase_tier(args)

        ordering_checks = evaluate_cross_tier_ordering(args, latest_full, latest_log, app_backup_dt)
        all_checks = sap_checks + db_checks + ordering_checks

    except PrerequisiteError as exc:
        err_msg = str(exc)
        print(f"ERROR: {err_msg}", file=sys.stderr)
        if args.json:
            error_report = {
                "overall_status": "ERROR",
                "checked_at": checked_at,
                "sid": args.sid,
                "db_type": args.db_type,
                "db_name": args.db_name,
                "mode": args.mode,
                "phase": args.phase,
                "error": err_msg,
            }
            print(json.dumps(error_report, indent=2))
        return 2

    final_status = overall_status(all_checks, args.strict)
    counts = {
        STATUS_PASS: sum(1 for c in all_checks if c.status == STATUS_PASS),
        STATUS_WARN: sum(1 for c in all_checks if c.status == STATUS_WARN),
        STATUS_FAIL: sum(1 for c in all_checks if c.status == STATUS_FAIL),
        STATUS_INFO: sum(1 for c in all_checks if c.status == STATUS_INFO),
    }

    report: Dict[str, Any] = {
        "overall_status": final_status,
        "checked_at": checked_at,
        "sid": args.sid,
        "db_type": args.db_type,
        "db_name": args.db_name,
        "mode": args.mode,
        "phase": args.phase,
        "strict": args.strict,
        "summary": counts,
        "checks": [asdict(c) for c in all_checks],
        "tiers": {
            "sap_app": sap_meta,
            "database": db_meta,
        },
    }

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_human_report(report)

    return 1 if final_status == STATUS_FAIL else 0


if __name__ == "__main__":
    sys.exit(main())

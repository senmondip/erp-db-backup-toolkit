#!/usr/bin/env bash
#
# db2-sybase-backup-report — DB2 / Sybase (SAP ASE) backup reporter
#
# WHAT IT DOES
#   Parses native backup logs from IBM Db2 and SAP ASE (Sybase) and emits a single
#   common report so one on-call human can answer "did last night's backups succeed?"
#   without knowing two different log dialects.
#
#   Two input modes, independently enabled:
#
#     1. Live mode (--db2-db / --ase-server)
#          Db2 : `db2 list history backup all for <DB>` — the authoritative record of
#                every backup operation, its type, timestamp and SQLCODE.
#          ASE : `isql` query against master..sysbackuphistory when available, else
#                the ASE errorlog is parsed (see file mode).
#     2. File mode (--db2-log / --ase-log / --dir)
#          Parses text the DBAs already collect: Db2 diagnostic log (db2diag.log) or
#          saved "list history" output, and the ASE errorlog / Backup Server log.
#          File mode needs no client software and no credentials, so it is the
#          default for cron-driven reporting.
#
#   Every parsed backup becomes one record: engine, instance/server, database,
#   backup type, start time, end time, duration, status, and the raw diagnostic
#   (SQLCODE / ASE message number) that decided the status. Records are then
#   aged against --max-age-hours to flag databases that simply never ran.
#
# WHAT IT ASSUMES
#   * bash 4+, GNU coreutils (date -d), grep, sed, awk. Verified at startup.
#   * Live Db2 mode assumes the script runs as a user whose environment is already
#     sourced (sqllib/db2profile) and who is CONNECT+SYSMON authorised, or that
#     DB2_USER/DB2_PASSWORD are exported. We never write credentials to argv,
#     because argv is world-readable in /proc on a shared DB host.
#   * Live ASE mode assumes an interfaces/sql.ini entry exists for the server name
#     and that ASE_USER/ASE_PASSWORD are exported. Password is fed to isql on
#     stdin (-P is avoided for the same /proc reason).
#   * Log timestamps are interpreted in the *local* timezone of this host. If the
#     logs came from a host in another timezone, set TZ= accordingly when invoking.
#   * Db2 history "Status" A/B mean completed; anything else, or a nonzero SQLCODE
#     in the accompanying operation record, is treated as failed. This is
#     deliberately pessimistic: a false alarm costs a page, a missed failure costs
#     the restore.
#   * Read-only. This script never starts, stops, or prunes a backup.
#
# HOW TO RUN
#   # nightly cron, parsing collected logs, machine-readable for a dashboard
#   db2-sybase-backup-report --dir /var/log/dbbackups --max-age-hours 26 --json
#
#   # single Db2 diagnostic log, human report
#   db2-sybase-backup-report --db2-log /db2/PRD/db2dump/db2diag.log
#
#   # live query against two Db2 databases and one ASE server
#   export DB2_USER=... DB2_PASSWORD=...
#   export ASE_USER=... ASE_PASSWORD=...
#   db2-sybase-backup-report --db2-db PRD --db2-db QAS --ase-server ASEPRD
#
#   # only complain when something is wrong (for alerting pipelines)
#   db2-sybase-backup-report --dir /var/log/dbbackups --failed-only --quiet
#
# EXIT STATUS
#   0  report produced, every backup found is healthy and within --max-age-hours
#   1  report produced, but at least one failure or stale/missing backup
#   2  usage error
#   3  environment error (missing tool, missing credentials, unreadable input)
#
set -uo pipefail
# NOTE: -e is intentionally omitted. This tool's whole job is to keep going when
# one database or one log file misbehaves; per-source failures are collected and
# reported instead of aborting the run.

readonly PROGNAME="${0##*/}"
readonly VERSION="1.3.0"

# ---------------------------------------------------------------------------
# Defaults (all overridable by flag; nothing site-specific is baked in)
# ---------------------------------------------------------------------------
MAX_AGE_HOURS=26          # 26 not 24: a nightly job that drifts an hour is not an incident
JSON_OUTPUT=0
FAILED_ONLY=0
QUIET=0
VERBOSE=0
NO_COLOR=0
LIVE_TIMEOUT=120          # seconds per db2/isql invocation; a hung client must not hang the report

declare -a DB2_DBS=()
declare -a ASE_SERVERS=()
declare -a DB2_LOGS=()
declare -a ASE_LOGS=()
declare -a SCAN_DIRS=()

# Collected results. One line per record, unit-separator delimited so that
# database names containing spaces or commas cannot break the format.
readonly US=$'\x1f'
declare -a RECORDS=()     # engine US source US database US type US start US end US duration_s US status US detail
declare -a SOURCE_ERRORS=()

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
setup_colors() {
	if [[ $NO_COLOR -eq 1 || ! -t 1 || -n "${NO_COLOR_ENV:-}" ]]; then
		C_RED= C_YEL= C_GRN= C_DIM= C_BLD= C_RST=
	else
		C_RED=$'\033[31m' C_YEL=$'\033[33m' C_GRN=$'\033[32m'
		C_DIM=$'\033[2m'  C_BLD=$'\033[1m'  C_RST=$'\033[0m'
	fi
}

# Diagnostics go to stderr so --json stdout stays parseable.
log()  { [[ $QUIET -eq 1 ]] || printf '%s\n' "$*" >&2; }
warn() { printf '%s%s:%s %s\n' "${C_YEL:-}" "$PROGNAME" "${C_RST:-}" "$*" >&2; }
err()  { printf '%s%s:%s %s\n' "${C_RED:-}" "$PROGNAME" "${C_RST:-}" "$*" >&2; }
dbg()  { [[ $VERBOSE -eq 1 ]] && printf '%s[debug] %s%s\n' "${C_DIM:-}" "$*" "${C_RST:-}" >&2; return 0; }

die() { err "$*"; exit 3; }
usage_die() { err "$*"; printf 'Try `%s --help`.\n' "$PROGNAME" >&2; exit 2; }

usage() {
	cat <<EOF
$PROGNAME $VERSION — parse IBM Db2 and SAP ASE (Sybase) backup logs into one report.

USAGE
  $PROGNAME [input options] [report options]

INPUT — FILE MODE (no DB client or credentials needed)
  --db2-log FILE        Db2 db2diag.log, or saved 'list history backup' output.
                        Repeatable.
  --ase-log FILE        SAP ASE errorlog or Backup Server log. Repeatable.
  --dir DIR             Scan DIR (non-recursive) and classify each readable file
                        by content. Repeatable.

INPUT — LIVE MODE (queries the engine directly)
  --db2-db DBNAME       Run 'db2 list history backup all for DBNAME'. Repeatable.
                        Needs the db2 CLI on PATH and a sourced db2profile.
                        Credentials, if required, from \$DB2_USER / \$DB2_PASSWORD.
  --ase-server SERVER   Query SERVER via isql. Repeatable. Needs isql on PATH,
                        \$SYBASE set, an interfaces/sql.ini entry for SERVER, and
                        \$ASE_USER / \$ASE_PASSWORD.
  --live-timeout SECS   Per-command timeout in live mode (default: $LIVE_TIMEOUT).

REPORT
  --max-age-hours N     Newest successful backup older than N hours is STALE.
                        Default: $MAX_AGE_HOURS.
  --failed-only         Report only FAILED and STALE records.
  --json                Emit JSON on stdout instead of a text table.
  -q, --quiet           Suppress progress chatter (findings still printed).
  -v, --verbose         Show parsing decisions on stderr.
  --no-color            Disable ANSI colour (also honours \$NO_COLOR_ENV).
  -h, --help            This text.
  --version             Print version.

ENVIRONMENT
  DB2_USER, DB2_PASSWORD   Db2 credentials. Passed via 'db2 connect ... using',
                           read from the environment, never from argv.
  ASE_USER, ASE_PASSWORD   ASE credentials. Password is written to isql's stdin.
  SYBASE, SYBASE_OCS       Standard SAP ASE client install variables.
  TZ                       Timezone used to interpret log timestamps.
  NO_COLOR_ENV             If set to anything, disables colour.

EXIT STATUS
  0 all healthy   1 failures or stale backups   2 usage error   3 environment error

EXAMPLES
  $PROGNAME --dir /var/log/dbbackups --max-age-hours 26 --json
  $PROGNAME --db2-log /db2/PRD/db2dump/db2diag.log --verbose
  $PROGNAME --db2-db PRD --ase-server ASEPRD --failed-only
EOF
}

# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
# Every value-taking flag validates that a value is actually present; otherwise
# `--dir --json` would silently consume --json as a directory name.
need_value() {
	[[ $# -ge 2 && -n "${2:-}" && "${2:0:2}" != "--" ]] \
		|| usage_die "option $1 requires a value"
}

parse_args() {
	while [[ $# -gt 0 ]]; do
		case "$1" in
			--db2-log)      need_value "$@"; DB2_LOGS+=("$2");     shift 2 ;;
			--ase-log)      need_value "$@"; ASE_LOGS+=("$2");     shift 2 ;;
			--dir)          need_value "$@"; SCAN_DIRS+=("$2");    shift 2 ;;
			--db2-db)       need_value "$@"; DB2_DBS+=("$2");      shift 2 ;;
			--ase-server)   need_value "$@"; ASE_SERVERS+=("$2");  shift 2 ;;
			--live-timeout) need_value "$@"; LIVE_TIMEOUT="$2";    shift 2 ;;
			--max-age-hours) need_value "$@"; MAX_AGE_HOURS="$2";  shift 2 ;;
			--failed-only)  FAILED_ONLY=1; shift ;;
			--json)         JSON_OUTPUT=1; shift ;;
			-q|--quiet)     QUIET=1;       shift ;;
			-v|--verbose)   VERBOSE=1;     shift ;;
			--no-color)     NO_COLOR=1;    shift ;;
			-h|--help)      usage; exit 0 ;;
			--version)      printf '%s %s\n' "$PROGNAME" "$VERSION"; exit 0 ;;
			--)             shift; break ;;
			-*)             usage_die "unknown option: $1" ;;
			*)              usage_die "unexpected positional argument: $1" ;;
		esac
	done

	[[ "$MAX_AGE_HOURS" =~ ^[0-9]+$ ]] \
		|| usage_die "--max-age-hours must be a non-negative integer (got '$MAX_AGE_HOURS')"
	[[ "$LIVE_TIMEOUT" =~ ^[0-9]+$ ]] \
		|| usage_die "--live-timeout must be a non-negative integer (got '$LIVE_TIMEOUT')"

	if [[ ${#DB2_LOGS[@]} -eq 0 && ${#ASE_LOGS[@]} -eq 0 && ${#SCAN_DIRS[@]} -eq 0 \
	      && ${#DB2_DBS[@]} -eq 0 && ${#ASE_SERVERS[@]} -eq 0 ]]; then
		usage_die "no input selected; give at least one of --dir, --db2-log, --ase-log, --db2-db, --ase-server"
	fi
}

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }

check_base_tools() {
	local missing=()
	local t
	for t in awk sed grep date; do
		have "$t" || missing+=("$t")
	done
	[[ ${#missing[@]} -eq 0 ]] || die "missing required tool(s): ${missing[*]}"

	# GNU `date -d` is used for every timestamp conversion. BSD/macOS date takes
	# -d as "daylight savings" and would silently produce garbage epochs, so this
	# is a hard gate rather than a warning.
	date -d '1970-01-01 00:00:00' +%s >/dev/null 2>&1 \
		|| die "this script needs GNU date (date -d). On macOS: 'brew install coreutils' and put gdate first on PATH."

	have timeout || warn "'timeout' not found; live commands will run without a time limit"
}

check_live_prereqs() {
	if [[ ${#DB2_DBS[@]} -gt 0 ]]; then
		have db2 || die "--db2-db given but 'db2' is not on PATH. Source the instance profile first (. ~db2inst1/sqllib/db2profile)."
		# One of the two must hold: either an implicit local connection works, or
		# both credential vars are present. Half a credential pair is always a
		# configuration mistake, so refuse it loudly instead of prompting.
		if [[ -n "${DB2_USER:-}" || -n "${DB2_PASSWORD:-}" ]]; then
			[[ -n "${DB2_USER:-}" && -n "${DB2_PASSWORD:-}" ]] \
				|| die "DB2_USER and DB2_PASSWORD must both be set, or neither (relying on implicit local authentication)"
		else
			dbg "no DB2_USER/DB2_PASSWORD; assuming implicit local authentication as $(id -un)"
		fi
	fi

	if [[ ${#ASE_SERVERS[@]} -gt 0 ]]; then
		have isql || die "--ase-server given but 'isql' is not on PATH. Set \$SYBASE and source \$SYBASE/SYBASE.sh."
		[[ -n "${SYBASE:-}" ]] || warn "\$SYBASE is unset; isql may not find interfaces/sql.ini"
		[[ -n "${ASE_USER:-}" ]] \
			|| die "--ase-server requires \$ASE_USER (and \$ASE_PASSWORD) to be exported"
		# An empty ASE_PASSWORD is legal for some sa configurations, so only the
		# variable's existence is checked, not its content.
		[[ -n "${ASE_PASSWORD+x}" ]] \
			|| die "--ase-server requires \$ASE_PASSWORD to be exported (export ASE_PASSWORD='' if the login has no password)"
	fi
}

# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------
now_epoch() { date +%s; }

# Convert a timestamp string to epoch seconds. Prints nothing on failure so
# callers can test with [[ -n ]] rather than trusting a sentinel value.
to_epoch() {
	local ts="$1" e
	[[ -n "$ts" ]] || return 1
	e=$(date -d "$ts" +%s 2>/dev/null) || return 1
	[[ -n "$e" ]] || return 1
	printf '%s' "$e"
}

# Db2 history timestamps are YYYYMMDDHHMMSS (14 chars) or YYYYMMDDHHMM (12).
# Normalise to something `date -d` accepts.
db2_ts_to_iso() {
	local raw="${1//[^0-9]/}"
	case ${#raw} in
		14) printf '%s-%s-%s %s:%s:%s' "${raw:0:4}" "${raw:4:2}" "${raw:6:2}" "${raw:8:2}" "${raw:10:2}" "${raw:12:2}" ;;
		12) printf '%s-%s-%s %s:%s:00' "${raw:0:4}" "${raw:4:2}" "${raw:6:2}" "${raw:8:2}" "${raw:10:2}" ;;
		8)  printf '%s-%s-%s 00:00:00' "${raw:0:4}" "${raw:4:2}" "${raw:6:2}" ;;
		*)  return 1 ;;
	esac
}

trim() {
	local s="$1"
	s="${s#"${s%%[![:space:]]*}"}"
	s="${s%"${s##*[![:space:]]}"}"
	printf '%s' "$s"
}

json_escape() {
	local s="$1"
	s="${s//\\/\\\\}"
	s="${s//\"/\\\"}"
	s="${s//$'\t'/\\t}"
	s="${s//$'\r'/\\r}"
	s="${s//$'\n'/\\n}"
	# Strip any remaining raw control characters rather than emit invalid JSON.
	printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037'
}

# add_record engine source database type start end status detail
# Duration is derived here so no caller has to repeat the arithmetic.
add_record() {
	local engine="$1" source="$2" db="$3" btype="$4" start="$5" end="$6" status="$7" detail="$8"
	local dur="" se ee

	se=$(to_epoch "$start") || se=""
	ee=$(to_epoch "$end")   || ee=""
	if [[ -n "$se" && -n "$ee" && "$ee" -ge "$se" ]]; then
		dur=$(( ee - se ))
	fi

	db=$(trim "${db:-unknown}")
	RECORDS+=("${engine}${US}${source}${US}${db}${US}${btype:-unknown}${US}${start}${US}${end}${US}${dur}${US}${status}${US}${detail}")
	dbg "record: $engine/$db type=$btype status=$status start=$start"
}

# ---------------------------------------------------------------------------
# Input classification
# ---------------------------------------------------------------------------
# Directory scanning must not guess from filenames — sites name these files
# anything. Sniff the first few hundred lines for engine-specific markers.
classify_log() {
	local f="$1" head_txt
	head_txt=$(head -n 400 -- "$f" 2>/dev/null) || return 1

	if grep -qE 'db2diag|FUNCTION: *DB2|SQL[0-9]{4}[NWIC]|Op +Obj +Timestamp\+Sequence|DB2 (BACKUP|RESTORE))?' <<<"$head_txt" \
	   && grep -qE 'db2diag|FUNCTION: *DB2|SQL[0-9]{4}[NWIC]|Op +Obj +Timestamp' <<<"$head_txt"; then
		printf 'db2'; return 0
	fi
	if grep -qiE 'Adaptive Server|Backup Server|kernel .*ASE|backupserver|sybmultbuf|DUMP DATABASE|Database .* dumped' <<<"$head_txt"; then
		printf 'ase'; return 0
	fi
	return 1
}

expand_scan_dirs() {
	local d f kind
	for d in "${SCAN_DIRS[@]}"; do
		if [[ ! -d "$d" ]]; then
			SOURCE_ERRORS+=("dir:$d${US}not a directory")
			err "not a directory: $d"
			continue
		fi
		if [[ ! -r "$d" || ! -x "$d" ]]; then
			SOURCE_ERRORS+=("dir:$d${US}not readable")
			err "directory not readable: $d"
			continue
		fi

		local found=0
		# Non-recursive on purpose: log trees can contain gigabytes of archived
		# dumps and a recursive sniff turns a 2-second report into a 10-minute one.
		while IFS= read -r -d '' f; do
			[[ -s "$f" ]] || continue
			[[ -r "$f" ]] || { warn "skipping unreadable file: $f"; continue; }
			kind=$(classify_log "$f") || { dbg "unrecognised log format, skipping: $f"; continue; }
			found=1
			case "$kind" in
				db2) DB2_LOGS+=("$f") ;;
				ase) ASE_LOGS+=("$f") ;;
			esac
			dbg "classified $f as $kind"
		done < <(find "$d" -maxdepth 1 -type f -print0 2>/dev/null)

		[[ $found -eq 1 ]] || warn "no recognisable Db2 or ASE logs found in $d"
	done
}

# ---------------------------------------------------------------------------
# Db2 parsing
# ---------------------------------------------------------------------------
# Two distinct formats land in the same parser because sites collect both.
#
# (a) `db2 list history backup all for DB` tabular output:
#
#      Op Obj Timestamp+Sequence Type Dev Earliest Log Current Log  Backup ID
#      -- --- ------------------ ---- --- ------------ ------------ --------------
#       B  D  20260909223001001   F    D  S0000123.LOG S0000123.LOG
#         ----------------------------------------------------------------------------
#         Contains 4 tablespace(s)
#         ...
#          Comment: DB2 BACKUP PRD OFFLINE
#       Start Time: 20260909223001
#         End Time: 20260909224512
#            Status: A
#      ----------------------------------------------------------------------------
#       SQLCA Information
#       sqlcode: 0   sqlstate: 00000
#
#     Op=B is backup; Type F/N/I/O/D = full/online-full/incremental/offline/delta;
#     Status A (active/available) or B (backup pending, i.e. done and usable) mean
#     success. Anything else — D (deleted), E (expired), X (do not use) — plus any
#     nonzero sqlcode, is a failure for reporting purposes.
#
# (b) db2diag.log entries. We key on the ADM8000-series admin messages, which are
#     the ones Db2 emits specifically for backup lifecycle events, and on
#     sqlcode-bearing backup failures.
parse_db2_log() {
	local f="$1"
	if [[ ! -f "$f" ]]; then
		SOURCE_ERRORS+=("db2:$f${US}file not found")
		err "Db2 log not found: $f"
		return 1
	fi
	if [[ ! -r "$f" ]]; then
		SOURCE_ERRORS+=("db2:$f${US}not readable")
		err "Db2 log not readable: $f"
		return 1
	fi

	local parsed=0
	local db_from_name
	db_from_name=$(db2_db_hint "$f")

	# --- Format (a): tabular list-history output ---------------------------
	if grep -qE '^[[:space:]]*(Op|B)[[:space:]]+' "$f" && grep -q 'Start Time' "$f"; then
		local block
		# Records are separated by the dashed rules db2 prints. awk emits one
		# flattened line per Op=B block with the fields we care about.
		while IFS="$US" read -r ts btype status sqlcode start end comment; do
			[[ -n "$ts$start" ]] || continue
			local db="$db_from_name"
			# `Comment: DB2 BACKUP <DBNAME> ONLINE` is the only place the database
			# name appears in list-history output, so mine it when present.
			if [[ "$comment" =~ [Bb][Aa][Cc][Kk][Uu][Pp][[:space:]]+([A-Za-z0-9_$#@-]+) ]]; then
				db="${BASH_REMATCH[1]}"
			fi

			local start_iso end_iso
			start_iso=$(db2_ts_to_iso "${start:-$ts}" 2>/dev/null) || start_iso=""
			end_iso=$(db2_ts_to_iso "${end:-}" 2>/dev/null) || end_iso=""

			local st="SUCCESS" detail="status=${status:-?}"
			if [[ -n "$sqlcode" && "$sqlcode" != "0" ]]; then
				st="FAILED"; detail="sqlcode=$sqlcode status=${status:-?}"
			elif [[ ! "${status:-}" =~ ^[AB]$ ]]; then
				st="FAILED"; detail="history status=${status:-?} (not A/B)"
			fi

			add_record "DB2" "$f" "${db:-unknown}" "$(db2_type_name "$btype")" \
				"$start_iso" "$end_iso" "$st" "$detail"
			parsed=1
		done < <(awk -v US="$US" '
			function flush() {
				if (inrec && op == "B") {
					printf "%s%s%s%s%s%s%s%s%s%s%s%s%s\n",
						ts, US, btype, US, status, US, sqlcode, US, start, US, end, US, comment
				}
				inrec=0; op=""; btype=""; status=""; sqlcode=""; start=""; end=""; comment=""
			}
			# Operation header line: "B  D  20260909223001001   F   D  ..."
			/^[[:space:]]*[A-Z][[:space:]]+[A-Z][[:space:]]+[0-9]{12,}/ {
				flush()
				inrec=1
				split($0, a, /[[:space:]]+/)
				i = (a[1] == "" ? 2 : 1)
				op    = a[i]
				btype = a[i+3]
				ts    = a[i+2]
				next
			}
			inrec && /Start Time:/  { sub(/.*Start Time:[[:space:]]*/,  "", $0); start  = $0; next }
			inrec && /End Time:/    { sub(/.*End Time:[[:space:]]*/,    "", $0); end    = $0; next }
			inrec && /Comment:/     { sub(/.*Comment:[[:space:]]*/,     "", $0); comment= $0; next }
			inrec && /Status:/      { sub(/.*Status:[[:space:]]*/,      "", $0); status = $1; next }
			inrec && /sqlcode:/     { if (match($0, /sqlcode:[[:space:]]*-?[0-9]+/)) {
			                             s = substr($0, RSTART, RLENGTH); sub(/sqlcode:[[:space:]]*/, "", s); sqlcode = s }
			                          next }
			END { flush() }
		' "$f")
	fi

	# --- Format (b): db2diag.log -------------------------------------------
	# ADM8000I/ADM8004I = backup completed successfully.
	# ADM8003C/ADM8006E/ADM8011C etc, and SQL2059/SQL2062/SQL2079 style codes,
	# indicate a failed or aborted backup.
	if grep -qE 'ADM8[0-9]{3}|FUNCTION: *DB2 UDB, database utilities' "$f"; then
		local line ts_raw ts_iso db msg st detail
		while IFS= read -r line; do
			# db2diag timestamp: 2026-09-09-22.30.01.123456+000
			ts_raw=$(sed -nE 's/^([0-9]{4}-[0-9]{2}-[0-9]{2})-([0-9]{2})\.([0-9]{2})\.([0-9]{2}).*/\1 \2:\3:\4/p' <<<"$line")
			ts_iso="$ts_raw"

			db=$(sed -nE 's/.*DB: *([A-Za-z0-9_$#@-]+).*/\1/p' <<<"$line")
			[[ -n "$db" ]] || db="$db_from_name"

			msg=$(sed -nE 's/.*(ADM8[0-9]{3}[A-Z]).*/\1/p' <<<"$line")

			if [[ "$msg" =~ ^ADM8(000|004|001)[A-Z]$ ]] || grep -qiE 'backup (of database .* )?(completed|was successful)' <<<"$line"; then
				st="SUCCESS"; detail="${msg:-diag}: backup completed"
			elif [[ -n "$msg" ]] || grep -qiE 'backup .*(failed|error|terminated|aborted)' <<<"$line"; then
				st="FAILED"
				local sqlcode
				sqlcode=$(sed -nE 's/.*(SQL[0-9]{4}[NWCI]?).*/\1/p' <<<"$line")
				detail="${msg:-diag}${sqlcode:+ $sqlcode}: $(trim "$(cut -c1-160 <<<"${line##*MESSAGE :}")")"
			else
				continue
			fi

			add_record "DB2" "$f" "${db:-unknown}" "unknown" "$ts_iso" "$ts_iso" "$st" "$detail"
			parsed=1
		done < <(grep -aE 'ADM8[0-9]{3}|[Bb]ackup .*(completed|successful|failed|terminated|aborted)' "$f" 2>/dev/null)
	fi

	if [[ $parsed -eq 0 ]]; then
		SOURCE_ERRORS+=("db2:$f${US}no backup records recognised")
		warn "no Db2 backup records recognised in $f"
		return 1
	fi
	return 0
}

# Db2 history Type column → human label.
db2_type_name() {
	case "${1:-}" in
		F) printf 'full-offline' ;;
		N) printf 'full-online' ;;
		I) printf 'incremental' ;;
		O) printf 'delta-online' ;;
		D) printf 'delta' ;;
		E) printf 'incremental-offline' ;;
		*) printf 'unknown' ;;
	esac
}

# Last-resort database name: many sites store logs as <DBNAME>_backup.log or
# under .../db2dump/<INSTANCE>/. Used only when the log itself is silent.
db2_db_hint() {
	local base="${1##*/}"
	base="${base%.log}"; base="${base%.txt}"; base="${base%.out}"
	base="${base%_backup}"; base="${base%-backup}"
	[[ "$base" == "db2diag" ]] && { printf ''; return; }
	printf '%s' "$base"
}

# ---------------------------------------------------------------------------
# SAP ASE (Sybase) parsing
# ---------------------------------------------------------------------------
# The ASE errorlog / Backup Server log is the common artefact. Key messages:
#
#   Backup Server: 4.141.2.55: [n] The 'dump database' operation completed
#   Backup Server: 3.43.1.1: Dump phase number 3 completed.
#   Database 'PRD' is now dumped.                          <- ASE-side success
#   Backup Server: 6.32.2.3: <error text>                   <- 6.x = error class
#   Msg 8009 ... DUMP DATABASE failed
#
# Errorlog timestamps are "00:0006:00000:00023:2026/09/09 22:30:01.42" or the
# newer ISO-ish "2026-09-09 22:30:01.42". Both are handled.
parse_ase_log() {
	local f="$1"
	if [[ ! -f "$f" ]]; then
		SOURCE_ERRORS+=("ase:$f${US}file not found")
		err "ASE log not found: $f"
		return 1
	fi
	if [[ ! -r "$f" ]]; then
		SOURCE_ERRORS+=("ase:$f${US}not readable")
		err "ASE log not readable: $f"
		return 1
	fi

	local parsed=0 line ts db st detail
	local server_hint
	server_hint=$(ase_server_hint "$f")

	while IFS= read -r line; do
		ts=$(ase_extract_ts "$line")
		db=$(sed -nE "s/.*[Dd]atabase '([^']+)'.*/\1/p" <<<"$line")
		[[ -n "$db" ]] || db=$(sed -nE "s/.*[Dd]atabase \"([^\"]+)\".*/\1/p" <<<"$line")

		if grep -qiE "is now dumped|'dump database' operation completed|DUMP is complete|Dump phase number 3 completed" <<<"$line"; then
			st="SUCCESS"; detail="$(trim "$(cut -c1-160 <<<"$line")")"
		elif grep -qiE 'DUMP (DATABASE|TRANSACTION) failed|Backup Server: *[56]\.|Msg 8009|Msg 3225|dump .*(failed|aborted|terminated)|Backup Server .*(error|cannot)' <<<"$line"; then
			st="FAILED"; detail="$(trim "$(cut -c1-160 <<<"$line")")"
		else
			continue
		fi

		# Transaction-log dumps are a different RPO obligation than database
		# dumps, so they are labelled separately rather than merged.
		local btype="dump-database"
		grep -qiE 'dump (transaction|tran)|transaction log' <<<"$line" && btype="dump-transaction"

		add_record "ASE" "$f" "${db:-${server_hint:-unknown}}" "$btype" "$ts" "$ts" "$st" "$detail"
		parsed=1
	done < <(grep -aiE "is now dumped|dump database|dump transaction|DUMP is complete|Backup Server|Msg 8009|Msg 3225" "$f" 2>/dev/null)

	if [[ $parsed -eq 0 ]]; then
		SOURCE_ERRORS+=("ase:$f${US}no backup records recognised")
		warn "no ASE backup records recognised in $f"
		return 1
	fi
	return 0
}

ase_extract_ts() {
	local line="$1" out
	# Newer format: 2026-09-09 22:30:01
	out=$(sed -nE 's/.*([0-9]{4}-[0-9]{2}-[0-9]{2})[ T]([0-9]{2}:[0-9]{2}:[0-9]{2}).*/\1 \2/p' <<<"$line")
	[[ -n "$out" ]] && { printf '%s' "$out"; return; }
	# Classic errorlog: ...:2026/09/09 22:30:01.42
	out=$(sed -nE 's#.*([0-9]{4})/([0-9]{2})/([0-9]{2}) ([0-9]{2}:[0-9]{2}:[0-9]{2}).*#\1-\2-\3 \4#p' <<<"$line")
	printf '%s' "$out"
}

ase_server_hint() {
	local base="${1##*/}"
	base="${base%.log}"; base="${base%_errorlog}"; base="${base%.errorlog}"
	[[ "$base" == "errorlog" ]] && { printf ''; return; }
	printf '%s' "$base"
}

# ---------------------------------------------------------------------------
# Live mode: Db2
# ---------------------------------------------------------------------------
run_with_timeout() {
	if have timeout; then
		timeout --kill-after=10s "${LIVE_TIMEOUT}s" "$@"
	else
		"$@"
	fi
}

query_db2_live() {
	local db="$1" tmp rc
	tmp=$(mktemp "${TMPDIR:-/tmp}/${PROGNAME}.db2.XXXXXX") || die "cannot create temp file"
	# Restrictive mode before anything is written: list-history output can name
	# backup images and log paths that are not for other local users to read.
	chmod 600 "$tmp"

	log "Querying Db2 database $db ..."

	# `db2 -x` strips headers, which would break the tabular parser, so plain
	# `db2` output is kept. Commands are run in one `db2 -tv` batch through a
	# here-doc so the password never appears in argv or in `ps`.
	if [[ -n "${DB2_USER:-}" ]]; then
		run_with_timeout db2 -v >"$tmp" 2>&1 <<-EOSQL
			connect to ${db} user ${DB2_USER} using '${DB2_PASSWORD}';
			list history backup all for ${db};
			connect reset;
		EOSQL
		rc=$?
	else
		run_with_timeout db2 -v >"$tmp" 2>&1 <<-EOSQL
			connect to ${db};
			list history backup all for ${db};
			connect reset;
		EOSQL
		rc=$?
	fi

	if [[ $rc -eq 124 || $rc -eq 137 ]]; then
		SOURCE_ERRORS+=("db2-live:$db${US}timed out after ${LIVE_TIMEOUT}s")
		err "db2 query for $db timed out after ${LIVE_TIMEOUT}s"
		rm -f -- "$tmp"; return 1
	fi

	# db2 exits nonzero for warnings too, so the exit code alone is not a verdict;
	# the SQLnnnn code in the body is what actually distinguishes the cases.
	local sqlerr
	sqlerr=$(grep -oE 'SQL[0-9]{4}[NC]' "$tmp" | head -n1)
	if [[ -n "$sqlerr" ]]; then
		local ctx
		ctx=$(grep -m1 -A2 "$sqlerr" "$tmp" | tr '\n' ' ')
		SOURCE_ERRORS+=("db2-live:$db${US}${sqlerr}: $(trim "$ctx")")
		err "db2 reported $sqlerr for database $db: $(trim "$ctx")"
		rm -f -- "$tmp"; return 1
	fi
	if grep -qi 'SQL1017N\|not found\|command not found' "$tmp"; then
		SOURCE_ERRORS+=("db2-live:$db${US}database not found or instance not started")
		err "db2: database $db not found, or the instance is not started"
		rm -f -- "$tmp"; return 1
	fi

	# Reuse the file parser: identical format, one code path to maintain.
	parse_db2_log "$tmp"
	local prc=$?
	# Rewrite the source label from the temp path to something meaningful.
	local i
	for i in "${!RECORDS[@]}"; do
		if [[ "${RECORDS[$i]}" == *"${US}${tmp}${US}"* ]]; then
			RECORDS[$i]="${RECORDS[$i]//${US}${tmp}${US}/${US}db2:${db}${US}}"
		fi
	done
	rm -f -- "$tmp"
	return $prc
}

# ---------------------------------------------------------------------------
# Live mode: SAP ASE
# ---------------------------------------------------------------------------
query_ase_live() {
	local server="$1" tmp rc
	tmp=$(mktemp "${TMPDIR:-/tmp}/${PROGNAME}.ase.XXXXXX") || die "cannot create temp file"
	chmod 600 "$tmp"

	log "Querying ASE server $server ..."

	# sysbackuphistory does not exist on every ASE version/patch level. Probe it
	# first; if absent, fall back to the errorlog, whose path we ask ASE for.
	# -w 4096 stops isql from wrapping long rows into unparseable fragments.
	# -b suppresses the banner. Password goes on stdin, never in argv.
	{
		printf '%s\n' "${ASE_PASSWORD:-}"
		cat <<-'EOSQL'
			set nocount on
			go
			if object_id('master..sysbackuphistory') is not null
			  select convert(char(8),'HIST'),
			         convert(char(30), dbname),
			         convert(char(12), case when lower(operation) like '%tran%'
			                                then 'dump-tran' else 'dump-db' end),
			         convert(char(20), convert(varchar(20), start_time, 23)),
			         convert(char(20), convert(varchar(20), end_time, 23)),
			         convert(char(10), case when status = 0 then 'SUCCESS' else 'FAILED' end),
			         convert(char(20), convert(varchar(20), status))
			    from master..sysbackuphistory
			   where start_time > dateadd(day, -14, getdate())
			   order by start_time
			else
			  select convert(char(8),'NOHIST'),
			         convert(char(200), value)
			    from master..sysconfigures c, master..syscurconfigs u
			   where c.config = u.config
			     and c.name = 'errorlog'
			go
		EOSQL
	} | run_with_timeout isql -U "${ASE_USER}" -S "$server" -b -w 4096 >"$tmp" 2>&1
	rc=$?

	if [[ $rc -eq 124 || $rc -eq 137 ]]; then
		SOURCE_ERRORS+=("ase-live:$server${US}timed out after ${LIVE_TIMEOUT}s")
		err "isql query for $server timed out after ${LIVE_TIMEOUT}s"
		rm -f -- "$tmp"; return 1
	fi

	# isql surfaces connection and permission problems as Msg lines, not exit codes.
	if grep -qiE 'Login failed|Msg 4002|ct_connect|Server .* not found|Unable to connect|Adaptive Server connection failed' "$tmp"; then
		local ctx
		ctx=$(grep -m1 -iE 'Login failed|Msg 4002|ct_connect|not found|Unable to connect|connection failed' "$tmp")
		SOURCE_ERRORS+=("ase-live:$server${US}$(trim "$ctx")")
		err "isql could not query $server: $(trim "$ctx"). Check \$ASE_USER/\$ASE_PASSWORD and the interfaces/sql.ini entry."
		rm -f -- "$tmp"; return 1
	fi

	local parsed=0
	if grep -q '^HIST' "$tmp"; then
		local tag db btype start end status rest
		while read -r tag db btype start_d start_t end_d end_t status rest; do
			[[ "$tag" == "HIST" ]] || continue
			add_record "ASE" "ase:$server" "$db" "$btype" \
				"$(trim "$start_d $start_t")" "$(trim "$end_d $end_t")" \
				"$status" "sysbackuphistory"
			parsed=1
		done < <(grep '^HIST' "$tmp")
	elif grep -q '^NOHIST' "$tmp"; then
		local elog
		elog=$(sed -nE 's/^NOHIST[[:space:]]+(.*[^[:space:]])[[:space:]]*$/\1/p' "$tmp" | head -n1)
		if [[ -n "$elog" && -r "$elog" ]]; then
			warn "$server has no sysbackuphistory; parsing its errorlog at $elog"
			parse_ase_log "$elog" && parsed=1
		else
			SOURCE_ERRORS+=("ase-live:$server${US}no sysbackuphistory and errorlog '${elog:-unknown}' is not readable from this host")
			err "$server has no sysbackuphistory, and its errorlog (${elog:-path unknown}) is not readable here. Pass --ase-log explicitly."
			rm -f -- "$tmp"; return 1
		fi
	fi

	rm -f -- "$tmp"
	if [[ $parsed -eq 0 ]]; then
		SOURCE_ERRORS+=("ase-live:$server${US}query returned no backup rows")
		warn "no backup rows returned for ASE server $server"
		return 1
	fi
	return 0
}

# ---------------------------------------------------------------------------
# Staleness analysis
# ---------------------------------------------------------------------------
# Per (engine, database, type), find the newest SUCCESS. If none is inside the
# window, emit a synthetic STALE record. This is the check that catches the
# genuinely dangerous case: a backup that stopped running altogether and
# therefore logs nothing at all.
declare -a STALE_RECORDS=()

analyse_staleness() {
	local now cutoff
	now=$(now_epoch)
	cutoff=$(( now - MAX_AGE_HOURS * 3600 ))

	declare -A newest_ok=() seen_key=()
	local rec engine source db btype start end dur status detail e key

	for rec in "${RECORDS[@]}"; do
		IFS="$US" read -r engine source db btype start end dur status detail <<<"$rec"
		key="${engine}/${db}/${btype}"
		seen_key["$key"]=1
		[[ "$status" == "SUCCESS" ]] || continue
		e=$(to_epoch "${end:-$start}") || continue
		if [[ -z "${newest_ok[$key]:-}" || "$e" -gt "${newest_ok[$key]}" ]]; then
			newest_ok["$key"]="$e"
		fi
	done

	for key in "${!seen_key[@]}"; do
		local latest="${newest_ok[$key]:-}"
		local eng="${key%%/*}" rest="${key#*/}"
		local dbn="${rest%/*}" typ="${rest##*/}"

		if [[ -z "$latest" ]]; then
			STALE_RECORDS+=("${eng}${US}analysis${US}${dbn}${US}${typ}${US}${US}${US}${US}STALE${US}no successful backup found in the parsed window")
		elif [[ "$latest" -lt "$cutoff" ]]; then
			local age_h=$(( (now - latest) / 3600 ))
			STALE_RECORDS+=("${eng}${US}analysis${US}${dbn}${US}${typ}${US}${US}$(date -d "@$latest" '+%Y-%m-%d %H:%M:%S')${US}${US}STALE${US}newest success is ${age_h}h old (limit ${MAX_AGE_HOURS}h)")
		fi
	done
}

# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------
fmt_duration() {
	local s="${1:-}"
	[[ "$s" =~ ^[0-9]+$ ]] || { printf '-'; return; }
	printf '%02d:%02d:%02d' $(( s / 3600 )) $(( s % 3600 / 60 )) $(( s % 60 ))
}

status_color() {
	case "$1" in
		SUCCESS) printf '%s' "${C_GRN:-}" ;;
		FAILED)  printf '%s' "${C_RED:-}" ;;
		STALE)   printf '%s' "${C_YEL:-}" ;;
		*)       printf '%s' "${C_DIM:-}" ;;
	esac
}

report_text() {
	local -a all=("${RECORDS[@]}" "${STALE_RECORDS[@]}")
	local rec engine source db btype start end dur status detail
	local n_ok=0 n_fail=0 n_stale=0

	printf '\n%sBackup report%s  generated %s  (host %s, TZ %s)\n' \
		"${C_BLD:-}" "${C_RST:-}" "$(date '+%Y-%m-%d %H:%M:%S %Z')" "$(hostname 2>/dev/null || printf 'unknown')" "${TZ:-system}"
	printf 'Staleness threshold: %sh\n\n' "$MAX_AGE_HOURS"

	printf '%-6s %-24s %-20s %-19s %-9s %-8s %s\n' \
		ENGINE DATABASE TYPE "START" DURATION STATUS DETAIL
	printf '%s\n' "$(printf '%.0s-' {1..118})"

	local shown=0
	for rec in "${all[@]}"; do
		[[ -n "$rec" ]] || continue
		IFS="$US" read -r engine source db btype start end dur status detail <<<"$rec"

		case "$status" in
			SUCCESS) ((n_ok++)) ;;
			FAILED)  ((n_fail++)) ;;
			STALE)   ((n_stale++)) ;;
		esac

		if [[ $FAILED_ONLY -eq 1 && "$status" == "SUCCESS" ]]; then
			continue
		fi

		printf '%-6s %-24s %-20s %-19s %-9s %s%-8s%s %s\n' \
			"$engine" "${db:0:24}" "${btype:0:20}" "${start:-${end:--}}" \
			"$(fmt_duration "$dur")" \
			"$(status_color "$status")" "$status" "${C_RST:-}" \
			"${detail:0:60}"
		shown=1
	done

	[[ $shown -eq 1 ]] || printf '(no records match the current filter)\n'

	printf '\n%sSummary:%s %d successful, %s%d failed%s, %s%d stale/missing%s\n' \
		"${C_BLD:-}" "${C_RST:-}" "$n_ok" \
		"$( [[ $n_fail  -gt 0 ]] && printf '%s' "${C_RED:-}" )" "$n_fail"  "${C_RST:-}" \
		"$( [[ $n_stale -gt 0 ]] && printf '%s' "${C_YEL:-}" )" "$n_stale" "${C_RST:-}"

	if [[ ${#SOURCE_ERRORS[@]} -gt 0 ]]; then
		printf '\n%sSources that could not be read (%d):%s\n' "${C_YEL:-}" "${#SOURCE_ERRORS[@]}" "${C_RST:-}"
		local se src reason
		for se in "${SOURCE_ERRORS[@]}"; do
			IFS="$US" read -r src reason <<<"$se"
			printf '  %-40s %s\n' "$src" "$reason"
		done
		printf '  A source that cannot be read is not a healthy backup. Investigate these first.\n'
	fi

	if [[ $n_fail -gt 0 || $n_stale -gt 0 ]]; then
		printf '\n%sAction required.%s Check the DETAIL column, then the named source log.\n' \
			"${C_BLD:-}" "${C_RST:-}"
	fi
}

report_json() {
	local -a all=("${RECORDS[@]}" "${STALE_RECORDS[@]}")
	local rec engine source db btype start end dur status detail
	local n_ok=0 n_fail=0 n_stale=0 first=1

	printf '{\n'
	printf '  "generated_at": "%s",\n' "$(date -Iseconds)"
	printf '  "host": "%s",\n' "$(json_escape "$(hostname 2>/dev/null || printf 'unknown')")"
	printf '  "max_age_hours": %s,\n' "$MAX_AGE_HOURS"
	printf '  "backups": [\n'

	for rec in "${all[@]}"; do
		[[ -n "$rec" ]] || continue
		IFS="$US" read -r engine source db btype start end dur status detail <<<"$rec"

		case "$status" in
			SUCCESS) ((n_ok++)) ;;
			FAILED)  ((n_fail++)) ;;
			STALE)   ((n_stale++)) ;;
		esac
		[[ $FAILED_ONLY -eq 1 && "$status" == "SUCCESS" ]] && continue

		[[ $first -eq 1 ]] || printf ',\n'
		first=0
		printf '    {"engine": "%s", "database": "%s", "type": "%s", "start": "%s", "end": "%s", "duration_seconds": %s, "status": "%s", "source": "%s", "detail": "%s"}' \
			"$(json_escape "$engine")" "$(json_escape "$db")" "$(json_escape "$btype")" \
			"$(json_escape "$start")" "$(json_escape "$end")" \
			"$( [[ "$dur" =~ ^[0-9]+$ ]] && printf '%s' "$dur" || printf 'null' )" \
			"$(json_escape "$status")" "$(json_escape "$source")" "$(json_escape "$detail")"
	done
	[[ $first -eq 1 ]] || printf '\n'
	printf '  ],\n'

	printf '  "source_errors": [\n'
	first=1
	local se src reason
	for se in "${SOURCE_ERRORS[@]+"${SOURCE_ERRORS[@]}"}"; do
		IFS="$US" read -r src reason <<<"$se"
		[[ $first -eq 1 ]] || printf ',\n'
		first=0
		printf '    {"source": "%s", "error": "%s"}' "$(json_escape "$src")" "$(json_escape "$reason")"
	done
	[[ $first -eq 1 ]] || printf '\n'
	printf '  ],\n'

	printf '  "summary": {"successful": %d, "failed": %d, "stale": %d, "source_errors": %d, "healthy": %s}\n' \
		"$n_ok" "$n_fail" "$n_stale" "${#SOURCE_ERRORS[@]}" \
		"$( [[ $n_fail -eq 0 && $n_stale -eq 0 && ${#SOURCE_ERRORS[@]} -eq 0 ]] && printf 'true' || printf 'false' )"
	printf '}\n'
}

# Exit code is computed from the same data the report shows, not from a variable
# mutated during printing, so --json and text always agree.
compute_exit_code() {
	local rec status
	local -a all=("${RECORDS[@]+"${RECORDS[@]}"}" "${STALE_RECORDS[@]+"${STALE_RECORDS[@]}"}")
	for rec in "${all[@]}"; do
		status=$(awk -F"$US" '{print $8}' <<<"$rec")
		[[ "$status" == "FAILED" || "$status" == "STALE" ]] && return 1
	done
	[[ ${#SOURCE_ERRORS[@]} -eq 0 ]] || return 1
	return 0
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
	parse_args "$@"
	setup_colors
	check_base_tools
	check_live_prereqs

	[[ ${#SCAN_DIRS[@]} -eq 0 ]] || expand_scan_dirs

	local f db srv
	for f in "${DB2_LOGS[@]+"${DB2_LOGS[@]}"}"; do parse_db2_log "$f"; done
	for f in "${ASE_LOGS[@]+"${ASE_LOGS[@]}"}"; do parse_ase_log "$f"; done
	for db in "${DB2_DBS[@]+"${DB2_DBS[@]}"}"; do query_db2_live "$db"; done
	for srv in "${ASE_SERVERS[@]+"${ASE_SERVERS[@]}"}"; do query_ase_live "$srv"; done

	if [[ ${#RECORDS[@]} -eq 0 && ${#SOURCE_ERRORS[@]} -eq 0 ]]; then
		die "no backup records were parsed from any input, and no input reported an error. Check that the logs/queries actually contain backup activity (re-run with --verbose)."
	fi

	analyse_staleness

	if [[ $JSON_OUTPUT -eq 1 ]]; then
		report_json
	else
		report_text
	fi

	compute_exit_code
}

main "$@"

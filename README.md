# erp-db-backup-toolkit

Reporting and validation scripts for SAP, DB2, and Sybase backup operations.

The scripts read native backup logs and job output from DB2, Sybase, and SAP systems and produce normalized reports and consistency verdicts. Input is the log and catalog output the database and SAP tools already write; no agent or database connection is required. Output is plain text and CSV.

## Scripts

| Script | Purpose |
|---|---|
| `db2-sybase-backup-report` | Parses native DB2 and Sybase backup logs into a common report format. |
| `sap-backup-consistency` | Verifies SAP-consistent backup ordering across the application and database tiers. |

## Requirements

- POSIX shell and standard utilities (`awk`, `sed`, `grep`, `date`)
- Read access to DB2 diagnostic logs, Sybase backup server logs, and SAP job logs
- Python 3.8+ for report formatting

## Usage

```sh
# Normalize DB2 and Sybase backup logs into a single report
./db2-sybase-backup-report --log-dir /var/log/db2 --format csv > backup-report.csv

# Check backup ordering across SAP application and database tiers
./sap-backup-consistency --sap-log /usr/sap/PRD/joblogs --db-log /var/log/db2
```

Run either script with `--help` for the full option list.

The scripts are generalised from production data-protection work and contain no customer data or site specifics.

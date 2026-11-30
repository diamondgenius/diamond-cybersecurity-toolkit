"""Normalize Nessus CSV exports without contacting scanned systems."""

import argparse
import csv
import json
import sys
from pathlib import Path

SEVERITIES = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}
REQUIRED = {"Plugin ID", "Risk", "Host", "Protocol", "Port", "Name"}
FIELDS = ["plugin_id", "host", "protocol", "port", "title", "severity",
          "cves", "description", "solution", "occurrences"]


def normalize(path):
    """Deduplicate by plugin, host, transport and port; retain highest severity.

    Repeated rows increment occurrences. CVEs are unioned. The first nonempty
    title, description and solution are retained; plugin output is excluded.
    """
    findings = {}
    with Path(path).open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        missing = REQUIRED - set(reader.fieldnames or [])
        if missing:
            raise ValueError("Missing Nessus columns: " + ", ".join(sorted(missing)))
        for line, row in enumerate(reader, 2):
            if None in row or any(value is None for value in row.values()):
                raise ValueError(f"Record {line}: inconsistent number of columns")
            row = {key: value.strip() for key, value in row.items()}
            if not all(row[key] for key in REQUIRED):
                raise ValueError(f"Record {line}: required values cannot be empty")
            severity = row["Risk"].lower()
            if severity not in SEVERITIES:
                raise ValueError(f"Record {line}: unsupported severity {row['Risk']!r}")
            try:
                port = int(row["Port"])
            except ValueError:
                raise ValueError(f"Record {line}: invalid port") from None
            if not 0 <= port <= 65535:
                raise ValueError(f"Record {line}: port must be between 0 and 65535")
            key = (row["Plugin ID"], row["Host"].lower(), row["Protocol"].lower(), port)
            cves = {v.strip() for v in row.get("CVE", "").split(",") if v.strip()}
            if key not in findings:
                findings[key] = dict(zip(FIELDS, [
                    key[0], row["Host"], key[2], port, row["Name"], severity,
                    sorted(cves), row.get("Description", ""), row.get("Solution", ""), 1,
                ]))
            else:
                existing = findings[key]
                existing["occurrences"] += 1
                existing["cves"] = sorted(set(existing["cves"]) | cves)
                if SEVERITIES[severity] > SEVERITIES[existing["severity"]]:
                    existing["severity"] = severity
                for field, column in [("description", "Description"), ("solution", "Solution")]:
                    if not existing[field]:
                        existing[field] = row.get(column, "")
    return sorted(findings.values(), key=lambda f: (
        -SEVERITIES[f["severity"]], f["host"].lower(), f["port"], f["protocol"], f["plugin_id"]))


def spreadsheet_safe(value):
    """Neutralize formulas when CSV values are opened in a spreadsheet."""
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Nessus CSV export (UTF-8)")
    parser.add_argument("--format", choices=["json", "csv"], default="json")
    parser.add_argument("--output", type=Path, required=True, help="New output file; never overwritten")
    args = parser.parse_args(argv)
    try:
        findings = normalize(args.input)
        with args.output.open("x", encoding="utf-8", newline="") as handle:
            if args.format == "json":
                json.dump({"schema_version": 1, "findings": findings}, handle, indent=2, ensure_ascii=False)
                handle.write("\n")
            else:
                writer = csv.DictWriter(handle, fieldnames=FIELDS)
                writer.writeheader()
                for finding in findings:
                    row = {**finding, "cves": ", ".join(finding["cves"])}
                    writer.writerow({key: spreadsheet_safe(value) for key, value in row.items()})
    except (OSError, UnicodeError, ValueError, csv.Error) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    print(f"Exported {len(findings)} unique findings to {args.output}")
    return 0

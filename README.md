# Diamond Cybersecurity Toolkit

Practical open-source utilities for small IT and cybersecurity teams.

**Status: initial prototype, version 0.1.0.** This is the proposed open-source
component of the Diamond Cybersecurity initiative, maintained by Renato Godinho.
It has no established adoption or external contribution history. Features listed
in the roadmap are plans, not available capabilities.

## Available today

- Read UTF-8 Nessus CSV exports locally, including files with a BOM.
- Normalize findings and consolidate repeated plugin/host/protocol/port entries.
- Retain the highest scanner severity and union CVE identifiers across duplicates.
- Sort findings by scanner severity and export JSON or spreadsheet-safe CSV.
- Refuse to overwrite an existing output file.

There are no runtime dependencies beyond Python 3.10+. No network requests,
active scanning, telemetry, AI accounts, or API keys are required.

## Quick start

From the repository root:

```bash
python -m diamond_toolkit examples/nessus-demo.csv --output demo-report.json
python -m diamond_toolkit examples/nessus-demo.csv --format csv --output demo-report.csv
python -m unittest discover -s tests -v
```

The synthetic example contains four records and produces three unique findings.
Use a new output filename on subsequent runs.

Optional installation in a virtual environment:

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell instead: .venv\Scripts\Activate.ps1
python -m pip install .
diamond-toolkit examples/nessus-demo.csv --output installed-demo.json
```

## Input and output

Export Nessus results as CSV with these required columns:
`Plugin ID`, `Risk`, `Host`, `Protocol`, `Port`, `Name`.
Optional columns: `CVE`, `Description`, `Solution`.

Recognized risks are Critical, High, Medium, Low and None (case insensitive).
Port 0 is accepted for host-level findings. CVE values may be comma separated
inside a quoted field. Extra scanner columns are ignored.

The JSON document contains `schema_version` and a `findings` array. Each finding
contains `plugin_id`, `host`, `protocol`, `port`, `title`, `severity`, `cves`,
`description`, `solution`, and `occurrences`. CSV uses the same fields, with CVEs
joined by commas. `occurrences` counts input rows, not independent confirmations.

Duplicate matching ignores host and protocol capitalization. The first nonempty
description and solution are retained; differing evidence is not merged. Plugin
output is excluded. This tool is a reporting helper, not an evidence archive.

## Limits and data handling

Scanner severity is preserved; this is **not business-risk prioritization**.
Validate findings, asset criticality and remediation decisions yourself. The
prototype loads unique findings into memory and has not been benchmarked for
large exports. Only Nessus CSV is currently supported.

Reports retain hostnames, addresses, descriptions and remediation text. They are
**not anonymized**. Keep real inputs and outputs outside the repository. Only
synthetic fixtures are included. See [SECURITY.md](SECURITY.md).

## Roadmap

- Additional scanner adapters, beginning with OpenVAS CSV.
- User-supplied asset context and transparent prioritization rules.
- Scan comparison with explicit handling of scope changes.
- Markdown remediation reports and ticket export.
- Generic incident response and assessment templates.

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and contribution guidance.
Code is provided under the [MIT License](LICENSE).

Resumo em português: ferramentas locais para transformar resultados de scanners
em informação organizada para equipas pequenas. A primeira versão importa CSV
do Nessus, consolida resultados repetidos e exporta CSV/JSON.

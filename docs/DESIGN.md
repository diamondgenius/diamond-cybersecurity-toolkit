# Initial design

The CLI validates the entire input before creating the output. Each row is
normalized into a common finding model and grouped by plugin ID, case-folded
host, lowercased protocol and numeric port. Severity ordering is explicit and
deterministic. Output paths use exclusive creation to protect existing files.

This first adapter targets Nessus CSV headers in English. A future adapter should
produce the same model while documenting source-specific semantics. Cross-scanner
matching is intentionally deferred: a CVE alone is not a reliable finding key.

All example records are newly created synthetic fixtures. The initial prototype
was prepared with AI assistance at the maintainer's request. Automated tests
exercise duplicate merging, transport separation, input validation, CSV quoting,
formula neutralization and output overwrite protection. Real-world validation
against authorized, sanitized exports remains future work.

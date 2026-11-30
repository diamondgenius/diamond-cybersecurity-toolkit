# Security policy

This project is an early prototype. Only the current main branch is maintained;
there are no response-time or production-support guarantees.

Do not disclose exploitable vulnerabilities or confidential scan data in public
issues. Use GitHub's private vulnerability reporting feature if available. If it
is unavailable, open a minimal issue asking the maintainer to establish a private
reporting channel, without including exploit details or sensitive information.

The toolkit reads local files and writes local reports. It does not scan hosts
or send data to third parties. Inputs and outputs can nevertheless contain
sensitive infrastructure information. Protect them accordingly. CSV exports
neutralize common spreadsheet formula prefixes; JSON retains original values.

Use only data you are authorized to process. No real organizational data or
pre-existing employer/client source code is included in this repository.

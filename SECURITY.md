# Security policy

This tool audits trust, so its own trustworthiness matters.

- Releases publish SHA-256 checksums. Verify before running.
- The script makes no network connections and uploads nothing.
  If you ever observe otherwise, that is a critical bug — report it.
- Report vulnerabilities privately via GitHub Security Advisories
  on this repository rather than a public issue.
- False positives are treated as bugs. A warning that cries wolf
  trains people to ignore the real one; please file them with the
  relevant report excerpt (redact anything private first).
- Never paste a full audit report publicly without reading it:
  reports contain your usernames, paths, network addresses and
  installed software.

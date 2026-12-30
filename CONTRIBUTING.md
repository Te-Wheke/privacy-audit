# Contributing

- One script, readable top to bottom, no dependencies beyond a
  standard Linux userland and python3. Keep it that way.
- Every check must explain itself in plain language in the report.
- Read-only by default. No network calls. No telemetry. Ever.
- New checks need a test fixture in `tests/` and must not execute
  the thing they inspect.
- False-positive fixes are first-class contributions.
- Platform collectors (macOS, Windows, Android) should write the
  same report format and the same baseline inventory lines.

# Contributing

Open an issue describing the analyst problem, expected evidence, and supported input format. Use a minimal synthetic reproduction; never upload real credentials, personal data, customer logs, or captures.

Keep parsing and analysis in separate, readable functions. Prefer standard-library functionality for the core CLI. New detection logic must state its scope, evidence requirements, ambiguity, and likely benign explanations. Add a meaningful regression case for a new input format, failure mode, or behavioral change.

Before submitting:

```bash
python3 -m unittest discover -s tests -v
python3 -m scripts.run_lab --output artifacts/contribution-check
```

Use a fresh lab output directory. Keep generated reports and actual evidence out of commits. Update input-format documentation and limitations alongside behavior changes. Report security issues through SECURITY.md rather than publishing sensitive details.

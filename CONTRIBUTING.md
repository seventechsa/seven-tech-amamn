# Contributing to Seven Tech Amamn

Thank you for your interest in contributing to **Seven Tech Amamn**! Contributions that add new defensive security rules, reduce false positives, improve localization, or expand framework coverage are very welcome.

## Quick Setup for Contributors

```bash
git clone https://github.com/seventechsa/seven-tech-amamn.git
cd seven-tech-amamn
pip install -e .
PYTHONPATH=src python3 -W error::ResourceWarning -m unittest discover -s tests -v
```

## Pull Request Guidelines

1. **All tests must pass with zero warnings:**
   ```bash
   PYTHONPATH=src python3 -W error::ResourceWarning -m unittest discover -s tests -v
   ```
2. **Maintain benchmark accuracy (`F1 = 1.0`):**
   ```bash
   PYTHONPATH=src python3 -m seven_tech_amamn.cli benchmark
   ```
   When adding or refining a SAST rule, add both a True Positive and True Negative test case to `src/seven_tech_amamn/benchmark.py`.
3. **Zero mandatory external dependencies:** Core scanners and the local web UI must rely only on Python's standard library.
4. **Bilingual support:** Add English message/remediation translations in `src/seven_tech_amamn/i18n.py` for any new finding `check` ID.
5. **Defensive scope only:** `seven-tech-amamn` is strictly a defensive pre-release auditing tool. Offensive exploit payloads, active fuzzers, or unauthorized attack features will not be accepted.

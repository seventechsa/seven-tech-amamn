## Summary
Describe the defensive improvement, bug fix, or rule refinement in this PR.

## Checklist
- [ ] All unit tests pass with zero warnings (`PYTHONPATH=src python3 -W error::ResourceWarning -m unittest discover -s tests -v`)
- [ ] Benchmark maintains `F1 = 1.0` (`PYTHONPATH=src python3 -m seven_tech_amamn.cli benchmark`)
- [ ] Added English translations in `src/seven_tech_amamn/i18n.py` for any new `check` IDs
- [ ] No mandatory external dependencies added to core scanners
- [ ] Strictly defensive scope (no offensive payloads or active exploitation)

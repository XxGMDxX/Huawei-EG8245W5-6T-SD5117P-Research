# Huawei EG8245W5-6T / SD5117P Research

Offline, reproducible tools and documentation for static analysis of UBI,
SquashFS, ARM boot components and preserved NAND evidence.

This public tree contains source code, tests and methodology only. It does not
contain NAND dumps, extracted Huawei firmware, private device data or Ghidra
projects. Results are labelled CONFIRMED, PARTIAL, HYPOTHESIS or BLOCKED.

See [README.es.md](README.es.md) and the bilingual documentation under `docs/`.

## Tests

```powershell
py -3 -m unittest discover -s tests -p "test_*.py" -q
```

The tools accept local evidence paths supplied by the operator. They do not
write NAND, flash devices or execute extracted firmware.

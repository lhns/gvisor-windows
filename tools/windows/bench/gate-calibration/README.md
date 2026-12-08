# Merge speed gate calibration (ADR 0052, results 3ze)

- `null.py DIR A:B ...`: per-row slowdown of column B over A (median of 3) from appspeed `speed-*.txt`.
- `pool.py TSV...`: pools same-code pairs and prints each row bound.
- `ovh.py`, `geo.py`, `mapcheck.py`: overhead rows, geometric means, checks against relabelled old runs.
- `nodeprof.py DIR`: lazy-fault PROFSTATS of Node legs.

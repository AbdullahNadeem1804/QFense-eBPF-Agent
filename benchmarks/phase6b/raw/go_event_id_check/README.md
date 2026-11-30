# Focused Go event-ID check

The retained full-run `raw/event_latencies.csv` predates the `event_id` column,
so it cannot show whether the rare extra Go ECDSA observation is a distinct
emission or a duplicate. This directory is a focused 10-pair rerun of the three
Go workloads (`go_mixed`, `go_high`, `container_go`) with `event_id` retained.

Command:

```
python3 run_bench.py --trials 10 \
  --workloads go_mixed,go_high,container_go \
  --out raw/go_event_id_check
```

Result: the overcount reproduced once, in `container_go` trial 44.

- 102 observed events for 101 expected, zero ring-buffer drops.
- 102 distinct event IDs, all for one workload PID.
- 22 `crypto/ecdsa.GenerateKey` entry events against 21 expected.
- `kernel_emitted=104`; the two extra kernel emissions are unrelated host Go
  processes filtered out by the exact workload path.

This shows the extra row is a separate event emission, not a duplicated CSV
row, duplicated database row or replayed delivery. It does not distinguish a
doubled probe firing from an extra function call.

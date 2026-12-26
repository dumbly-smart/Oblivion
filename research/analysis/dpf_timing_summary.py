"""Summarise the DPF timing run described in docs/DPF_TIMING_PROTOCOL_20261227.md.

Reads samples.jsonl and metadata.json from a run directory and writes summary.json
next to them. The raw files are not modified. Usage:

    .venv/bin/python -I research/analysis/dpf_timing_summary.py <run-dir>

The analysis is descriptive: medians and percentiles over the per-query samples,
and the median and range over the 30 per-trial medians. It reports no significance
test. Trials are the independent units.
"""

import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path


def percentile(sorted_values, fraction):
    if not sorted_values:
        raise ValueError("no samples")
    index = min(len(sorted_values) - 1, max(0, round(fraction * (len(sorted_values) - 1))))
    return sorted_values[index]


def summarise(run_dir: Path) -> dict:
    samples = defaultdict(list)  # (geometry, phase) -> [(trial, ns)]
    with open(run_dir / "samples.jsonl", encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
            samples[(record["geometry"], record["phase"])].append(
                (record["trial"], record["ns"])
            )

    metadata = json.loads((run_dir / "metadata.json").read_text(encoding="utf-8"))
    result = {"metadata_checked": {
        "queries_collected": metadata["queries_collected"],
        "load_1min_before": metadata["load_1min_before"],
        "load_1min_after": metadata["load_1min_after"],
        "config_sha256": metadata["config_sha256"],
    }, "phases": {}}

    for (geometry, phase), entries in sorted(samples.items()):
        values = sorted(ns for _, ns in entries)
        per_trial = defaultdict(list)
        for trial, ns in entries:
            per_trial[trial].append(ns)
        trial_medians = [statistics.median(v) for _, v in sorted(per_trial.items())]
        result["phases"].setdefault(geometry, {})[phase] = {
            "samples": len(values),
            "trials": len(trial_medians),
            "median_us": statistics.median(values) / 1000,
            "p05_us": percentile(values, 0.05) / 1000,
            "p95_us": percentile(values, 0.95) / 1000,
            "median_of_trial_medians_us": statistics.median(trial_medians) / 1000,
            "min_trial_median_us": min(trial_medians) / 1000,
            "max_trial_median_us": max(trial_medians) / 1000,
        }
    return result


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: dpf_timing_summary.py <run-dir>", file=sys.stderr)
        return 2
    run_dir = Path(sys.argv[1])
    summary = summarise(run_dir)
    (run_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    for geometry, phases in summary["phases"].items():
        print(f"== {geometry}")
        for phase, row in phases.items():
            print(
                f"  {phase:14s} median {row['median_us']:12.1f} us  "
                f"p05 {row['p05_us']:12.1f}  p95 {row['p95_us']:12.1f}  "
                f"trial-median range [{row['min_trial_median_us']:.1f}, {row['max_trial_median_us']:.1f}]"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

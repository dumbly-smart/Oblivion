#!/usr/bin/env python3
"""Independent replay and integrity checks for socket invocation studies.

This module intentionally does not import the socket attack evaluator or its
feature helpers. It reconstructs the observer feature matrix from retained raw
frames, fits the preregistered model, recomputes all statistics, and only then
compares the saved predictions and reports with that replay.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import math
import platform
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Mapping, Sequence

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import balanced_accuracy_score, roc_auc_score


class BundleVerificationError(ValueError):
    """The retained study bundle does not satisfy its frozen contract."""


FROZEN_CONFIG = {
    "version": 1,
    "seed": 20261033,
    "trials": 30,
    "sessions": 4,
    "operations": 16,
    "epoch_ms": 100,
}
MODES = tuple("ABCDEFG")
BATCHED_MODES = frozenset(("E", "G"))
FEATURE_NAMES = (
    "request_bytes",
    "response_bytes",
    "log1p_response_latency_ns",
    "mad_scaled_response_latency",
    "log1p_interarrival_ns",
    "latency_midrank_fraction",
)
SOURCE_REQUIRED = frozenset(
    (
        "Cargo.toml",
        "Cargo.lock",
        "research/requirements.lock",
        "research/analysis/invocation_boundary_attack.py",
        "research/analysis/invocation_context_attack.py",
        "research/analysis/socket_invocation_attack.py",
        "research/analysis/collect_socket_invocation_attack.py",
        "research/analysis/verify_socket_invocation_bundle.py",
        "crates/oblivion-harness/src/main.rs",
        "crates/oblivion-harness/src/system.rs",
    )
)
TRUTH_FIELDS = frozenset(("step", "label"))
EVENT_FIELDS = frozenset(
    ("version", "observer", "direction", "sequence", "bytes", "elapsed_ns", "frame")
)
SCHEDULE_COUNTS = {0: 8, 1: 4, 2: 4}
MAX_JSON_BYTES = 32 * 1024 * 1024
MAX_TRACE_BYTES = 1024 * 1024
MAX_MANIFEST_FILES = 10_000
MAX_MANIFEST_BYTES = 2 * 1024 * 1024 * 1024
MAX_COUNTER = (1 << 63) - 1


@dataclass(frozen=True)
class AttackRow:
    trial: int
    session: int
    step: int
    label: int
    features: tuple[float, float, float, float, float, float]


def _fail_constant(value: str):
    raise BundleVerificationError(f"non-finite JSON number: {value}")


def _object_without_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise BundleVerificationError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _read_json(path: Path, *, limit: int = MAX_JSON_BYTES):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise BundleVerificationError(f"missing, linked, or oversized JSON file: {path}")
    try:
        return json.loads(
            path.read_text(encoding="utf-8"),
            parse_constant=_fail_constant,
            object_pairs_hook=_object_without_duplicates,
        )
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise BundleVerificationError(f"invalid JSON file: {path}") from error


def _read_json_object(path: Path, *, limit: int = MAX_JSON_BYTES) -> dict:
    value = _read_json(path, limit=limit)
    if not isinstance(value, dict):
        raise BundleVerificationError(f"expected JSON object: {path}")
    return value


def _read_jsonl(path: Path, *, limit: int = MAX_TRACE_BYTES) -> list[dict]:
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise BundleVerificationError(f"missing, linked, or oversized JSONL file: {path}")
    rows = []
    try:
        with path.open("r", encoding="utf-8") as source:
            for line_number, line in enumerate(source, 1):
                if not line.strip():
                    raise BundleVerificationError(
                        f"blank JSONL record at {path}:{line_number}"
                    )
                try:
                    row = json.loads(
                        line,
                        parse_constant=_fail_constant,
                        object_pairs_hook=_object_without_duplicates,
                    )
                except (json.JSONDecodeError, UnicodeError) as error:
                    raise BundleVerificationError(
                        f"invalid JSONL record at {path}:{line_number}"
                    ) from error
                if not isinstance(row, dict):
                    raise BundleVerificationError(
                        f"JSONL record is not an object at {path}:{line_number}"
                    )
                rows.append(row)
    except OSError as error:
        raise BundleVerificationError(f"cannot read JSONL file: {path}") from error
    return rows


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with Path(path).open("rb") as source:
            for block in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(block)
    except OSError as error:
        raise BundleVerificationError(f"cannot hash file: {path}") from error
    return digest.hexdigest()


def _safe_relative(value: object, name: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\\" in value:
        raise BundleVerificationError(f"invalid relative path in {name}")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in ("", ".", "..") for part in path.parts):
        raise BundleVerificationError(f"unsafe relative path in {name}")
    return path


def _integer(value: object, name: str, *, minimum: int = 0, maximum: int = MAX_COUNTER) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not minimum <= value <= maximum
    ):
        raise BundleVerificationError(f"invalid bounded integer: {name}")
    return value


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise BundleVerificationError(message)


def _validate_config(value: object, name: str) -> dict:
    _require(isinstance(value, Mapping), f"{name} must be a JSON object")
    _require(set(value) == set(FROZEN_CONFIG), f"{name} has an unexpected schema")
    for key, expected in FROZEN_CONFIG.items():
        actual = value[key]
        _require(
            type(actual) is type(expected) and actual == expected,
            f"{name} differs from the frozen preregistration",
        )
    return dict(FROZEN_CONFIG)


def _config_argument(config: Mapping[str, object] | Path | str) -> dict:
    if isinstance(config, (str, Path)):
        config = _read_json_object(Path(config))
    return _validate_config(config, "verification config")


def _manifest(directory: Path) -> dict:
    directory = Path(directory)
    if directory.is_symlink() or not directory.is_dir():
        raise BundleVerificationError(f"collection path is not a real directory: {directory}")
    entries = []
    total_bytes = 0
    for path in sorted(directory.rglob("*")):
        if path.is_symlink():
            raise BundleVerificationError(f"symbolic link in evidence directory: {path}")
        if path.is_file():
            total_bytes += path.stat().st_size
            _require(len(entries) < MAX_MANIFEST_FILES, "evidence directory has too many files")
            _require(total_bytes <= MAX_MANIFEST_BYTES, "evidence directory exceeds the byte limit")
            entries.append(
                {
                    "path": path.relative_to(directory).as_posix(),
                    "size_bytes": path.stat().st_size,
                    "sha256": _sha256(path),
                }
            )
    return {"files": entries, "file_count": len(entries)}


def _same_json(expected: object, actual: object, where: str) -> None:
    if isinstance(expected, bool) or isinstance(actual, bool):
        if type(expected) is not type(actual) or expected != actual:
            raise BundleVerificationError(f"saved value differs from replay at {where}")
        return
    if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
        if type(expected) is not type(actual):
            raise BundleVerificationError(f"saved number type differs at {where}")
        if not math.isfinite(float(expected)) or not math.isfinite(float(actual)):
            raise BundleVerificationError(f"non-finite number at {where}")
        if not math.isclose(float(expected), float(actual), rel_tol=0.0, abs_tol=1e-12):
            raise BundleVerificationError(f"saved number differs from replay at {where}")
        return
    if isinstance(expected, dict) and isinstance(actual, dict):
        if set(expected) != set(actual):
            raise BundleVerificationError(f"saved object fields differ at {where}")
        for key in expected:
            _same_json(expected[key], actual[key], f"{where}.{key}")
        return
    if isinstance(expected, list) and isinstance(actual, list):
        if len(expected) != len(actual):
            raise BundleVerificationError(f"saved list length differs at {where}")
        for index, (left, right) in enumerate(zip(expected, actual, strict=True)):
            _same_json(left, right, f"{where}[{index}]")
        return
    if type(expected) is not type(actual) or expected != actual:
        raise BundleVerificationError(f"saved value differs from replay at {where}")


def _check_provenance(bundle: Path, document: Mapping[str, object]) -> dict:
    provenance = document.get("provenance")
    _require(isinstance(provenance, Mapping), "experiment provenance is missing")
    commit = provenance.get("source_commit")
    _require(
        isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}", commit) is not None,
        "source commit is malformed",
    )
    _require(provenance.get("source_dirty_paths") == [], "collection source tree was dirty")

    source_hashes = provenance.get("source_hashes")
    _require(isinstance(source_hashes, Mapping), "source hashes are missing")
    _require(SOURCE_REQUIRED.issubset(source_hashes), "required source hashes are absent")
    snapshot_value = provenance.get("source_snapshot_directory")
    snapshot_relative = _safe_relative(snapshot_value, "source snapshot directory")
    _require(
        snapshot_relative.as_posix() == "provenance/source",
        "source snapshot directory differs from its frozen location",
    )
    provenance_root = bundle / "provenance"
    _require(
        provenance_root.is_dir() and not provenance_root.is_symlink(),
        "provenance root is missing or is a symbolic link",
    )
    snapshot_root = bundle.joinpath(*snapshot_relative.parts)
    _require(snapshot_root.is_dir() and not snapshot_root.is_symlink(), "source snapshot is missing")
    _require(
        {item.name for item in snapshot_root.parent.iterdir()}
        == {snapshot_root.name, Path(str(provenance.get("bundle_harness_binary"))).name},
        "provenance directory has unexpected entries",
    )

    listed = set()
    for relative_value, expected_hash in source_hashes.items():
        relative = _safe_relative(relative_value, "source hash map")
        _require(
            isinstance(expected_hash, str)
            and re.fullmatch(r"[0-9a-f]{64}", expected_hash) is not None,
            f"invalid source digest for {relative_value}",
        )
        snapshot = snapshot_root.joinpath(*relative.parts)
        _require(snapshot.is_file() and not snapshot.is_symlink(), f"source snapshot is missing: {relative_value}")
        _require(_sha256(snapshot) == expected_hash, f"source snapshot hash mismatch: {relative_value}")
        listed.add(relative.as_posix())
    actual_source_files = set()
    for path in snapshot_root.rglob("*"):
        _require(not path.is_symlink(), f"symbolic link in source snapshot: {path}")
        if path.is_file():
            actual_source_files.add(path.relative_to(snapshot_root).as_posix())
    _require(actual_source_files == listed, "source snapshot file set differs from its hash map")

    binary_relative = _safe_relative(
        provenance.get("bundle_harness_binary"), "bundle harness binary"
    )
    _require(
        binary_relative.as_posix() == "provenance/oblivion-harness",
        "captured harness binary path differs from its frozen location",
    )
    binary = bundle.joinpath(*binary_relative.parts)
    expected_binary_hash = provenance.get("binary_sha256")
    _require(binary.is_file() and not binary.is_symlink(), "captured harness binary is missing")
    _require(
        isinstance(expected_binary_hash, str)
        and re.fullmatch(r"[0-9a-f]{64}", expected_binary_hash) is not None
        and _sha256(binary) == expected_binary_hash,
        "captured harness binary hash mismatch",
    )
    original_binary = provenance.get("harness_binary_path")
    _require(isinstance(original_binary, str) and original_binary, "harness binary path is missing")
    environment = provenance.get("environment")
    _require(isinstance(environment, Mapping), "collection environment is missing")
    packages = environment.get("packages")
    _require(isinstance(packages, Mapping), "collection dependency versions are missing")
    for distribution in ("numpy", "scipy", "scikit-learn", "cryptography"):
        try:
            current = importlib.metadata.version(distribution)
        except importlib.metadata.PackageNotFoundError as error:
            raise BundleVerificationError(f"verifier dependency is unavailable: {distribution}") from error
        _require(packages.get(distribution) == current, f"dependency version differs: {distribution}")
    _require(environment.get("python") == platform.python_version(), "Python version differs from collection")
    _require(
        environment.get("python_implementation") == platform.python_implementation(),
        "Python implementation differs from collection",
    )
    return dict(provenance)


def _check_collection(
    bundle: Path,
    document: Mapping[str, object],
    phase_name: str,
    modes: Sequence[str],
    provenance: Mapping[str, object],
) -> tuple[dict[tuple[int, int], list[int]], int, dict[str, list[AttackRow]]]:
    phases = document.get("phases")
    _require(isinstance(phases, Mapping), "experiment phases are missing")
    phase = phases.get(f"{phase_name}_collection")
    _require(isinstance(phase, Mapping), f"{phase_name} collection metadata is missing")
    _require(phase.get("status") == "complete" and phase.get("exit_code") == 0, f"{phase_name} collection did not complete")
    _require(phase.get("mode_selection") == list(modes), f"{phase_name} mode selection differs")
    output_name = "control-raw" if phase_name == "control" else "protected-raw"
    _require(phase.get("output_directory") == output_name, f"{phase_name} output directory differs")
    command = phase.get("command")
    _require(
        isinstance(command, list)
        and len(command) == 5
        and all(isinstance(part, str) for part in command)
        and command[0] == provenance.get("harness_binary_path")
        and command[1] == "system-tcp"
        and Path(command[3]).name == output_name
        and command[4] == ",".join(modes),
        f"{phase_name} collection command is inconsistent",
    )

    collection = bundle / output_name
    actual_manifest = _manifest(collection)
    for mode in modes:
        _require(
            (collection / mode).is_dir() and not (collection / mode).is_symlink(),
            f"{phase_name} collection is missing mode {mode}",
        )
    actual_modes = {
        item.name
        for item in collection.iterdir()
        if item.is_dir()
    }
    _require(actual_modes == set(modes), f"{phase_name} collection has extra modes")
    _require(
        {item.name for item in collection.iterdir()}
        == {"config.json", "mode-selection.json", "metrics.jsonl", *modes},
        f"{phase_name} collection has unexpected top-level entries",
    )
    manifest_name = phase.get("raw_manifest_file")
    expected_manifest_name = f"{phase_name}-raw-manifest.json"
    _require(manifest_name == expected_manifest_name, f"{phase_name} manifest filename differs")
    recorded_manifest = _read_json_object(bundle / expected_manifest_name)
    _same_json(actual_manifest, recorded_manifest, f"{phase_name} raw manifest")
    _same_json(actual_manifest, phase.get("raw_manifest"), f"{phase_name} phase manifest")

    expected_paths = {"config.json", "mode-selection.json", "metrics.jsonl"}
    session_names = {
        f"{trial}-{session}"
        for trial in range(FROZEN_CONFIG["trials"])
        for session in range(FROZEN_CONFIG["sessions"])
    }
    for mode in modes:
        mode_directory = collection / mode
        _require(mode_directory.is_dir() and not mode_directory.is_symlink(), f"{phase_name} missing mode {mode}")
        _require({item.name for item in mode_directory.iterdir()} == session_names, f"{phase_name} mode {mode} has missing or extra sessions")
        for session_name in session_names:
            expected_paths.add(f"{mode}/{session_name}/ground-truth.jsonl")
            expected_paths.add(f"{mode}/{session_name}/socket-observer.jsonl")
            expected_paths.add(f"{mode}/{session_name}/observer.jsonl")
            expected_paths.add(f"{mode}/{session_name}/storage-observer.jsonl")
            expected_paths.add(f"{mode}/{session_name}/private.jsonl")
            session_directory = mode_directory / session_name
            _require(
                {item.name for item in session_directory.iterdir()}
                == {
                    "ground-truth.jsonl",
                    "socket-observer.jsonl",
                    "observer.jsonl",
                    "storage-observer.jsonl",
                    "private.jsonl",
                },
                f"{phase_name} session has unexpected entries",
            )
    manifest_paths = {item["path"] for item in actual_manifest["files"]}
    _require(manifest_paths == expected_paths, f"{phase_name} raw file set is incomplete or unexpected")

    collected_config = _read_json_object(collection / "config.json", limit=4096)
    _validate_config(collected_config, f"{phase_name} collected config")
    selection = _read_json_object(collection / "mode-selection.json", limit=4096)
    expected_selection = {"version": 1, "modes": list(modes)}
    _same_json(expected_selection, selection, f"{phase_name} mode selection")

    for stream in ("stdout", "stderr"):
        log_name = phase.get(f"{stream}_file")
        expected_name = f"{phase_name}-collection.{stream}.txt"
        _require(log_name == expected_name, f"{phase_name} {stream} log path differs")
        log_path = bundle / expected_name
        _require(log_path.is_file() and not log_path.is_symlink(), f"{phase_name} {stream} log is missing")
        _require(_sha256(log_path) == phase.get(f"{stream}_sha256"), f"{phase_name} {stream} log hash mismatch")

    schedules: dict[tuple[int, int], list[int]] = {}
    rows_by_mode: dict[str, list[AttackRow]] = {mode: [] for mode in modes}
    for mode in modes:
        for trial in range(FROZEN_CONFIG["trials"]):
            for session in range(FROZEN_CONFIG["sessions"]):
                path = collection / mode / f"{trial}-{session}"
                schedule, observations = _parse_session(path, mode, trial, session)
                coordinate = (trial, session)
                if mode == modes[0]:
                    schedules[coordinate] = schedule
                else:
                    _require(schedule == schedules[coordinate], f"{phase_name} schedules are not paired across modes")
                rows_by_mode[mode].extend(observations)

    return schedules, actual_manifest["file_count"], rows_by_mode


def _parse_session(
    directory: Path, mode: str, trial: int, session: int
) -> tuple[list[int], list[AttackRow]]:
    truth_rows = _read_jsonl(directory / "ground-truth.jsonl")
    labels: dict[int, int] = {}
    for row in truth_rows:
        _require(set(row) == TRUTH_FIELDS, "private schedule row has unexpected fields")
        step = _integer(row.get("step"), "private step", maximum=FROZEN_CONFIG["operations"] - 1)
        label = _integer(row.get("label"), "private label", maximum=2)
        _require(label in SCHEDULE_COUNTS and step not in labels, "invalid private schedule row")
        labels[step] = label
    _require(
        sorted(labels) == list(range(FROZEN_CONFIG["operations"])),
        "private schedule does not cover every operation",
    )
    counts = Counter(labels.values())
    _require(dict(counts) == SCHEDULE_COUNTS, "private schedule class counts differ")
    schedule = [labels[step] for step in range(FROZEN_CONFIG["operations"])]

    events = _read_jsonl(directory / "socket-observer.jsonl")
    _require(bool(events), "empty socket observer trace")
    prior_timestamp = -1
    seen: dict[int, set[str]] = defaultdict(set)
    ordered = []
    for event in events:
        _require(set(event) == EVENT_FIELDS, "socket event has unexpected fields")
        _require(_integer(event.get("version"), "event version", minimum=1, maximum=1) == 1, "unsupported socket event version")
        _require(event.get("observer") == "invocation", "socket event observer differs")
        direction = event.get("direction")
        _require(direction in ("request", "response"), "invalid socket direction")
        sequence = _integer(event.get("sequence"), "event sequence", maximum=31)
        _require(direction not in seen[sequence], "duplicate socket event direction")
        seen[sequence].add(direction)
        byte_count = _integer(event.get("bytes"), "framed byte count", minimum=5, maximum=1024)
        timestamp = _integer(event.get("elapsed_ns"), "observer timestamp")
        _require(timestamp >= prior_timestamp, "socket timestamps are not monotonic")
        prior_timestamp = timestamp
        frame = event.get("frame")
        _require(
            isinstance(frame, list)
            and len(frame) + 4 == byte_count
            and all(
                not isinstance(byte, bool) and isinstance(byte, int) and 0 <= byte <= 255
                for byte in frame
            ),
            "socket frame bytes do not match their length prefix",
        )
        ordered.append((sequence, direction))

    visible_steps = [
        step
        for step, label in enumerate(schedule)
        if mode in BATCHED_MODES or label != 0
    ]
    _require(len(events) == len(visible_steps) * 2, "visible socket event count differs from schedule")
    expected_order = [
        (sequence, direction)
        for sequence in range(len(visible_steps))
        for direction in ("request", "response")
    ]
    _require(ordered == expected_order, "socket events are not ordered request/response pairs")

    by_sequence = defaultdict(dict)
    for event in events:
        by_sequence[event["sequence"]][event["direction"]] = event
    output = []
    previous_request: int | None = None
    encrypted = mode != "A"
    expected_request = 232 if encrypted else 196
    for sequence, step in enumerate(visible_steps):
        label = schedule[step]
        request = by_sequence[sequence]["request"]
        response = by_sequence[sequence]["response"]
        request_bytes = _integer(request["bytes"], "request bytes", minimum=1)
        response_bytes = _integer(response["bytes"], "response bytes", minimum=1)
        _require(request_bytes == expected_request, "request frame shape differs from mode")
        expected_response = 232 if encrypted else (69 if label == 1 else 9)
        _require(response_bytes == expected_response, "response frame shape differs from mode")
        request_ns = _integer(request["elapsed_ns"], "request timestamp")
        response_ns = _integer(response["elapsed_ns"], "response timestamp")
        _require(response_ns >= request_ns, "response precedes request")
        interarrival = request_ns if previous_request is None else request_ns - previous_request
        _require(interarrival >= 0, "request interarrival is negative")
        previous_request = request_ns
        function_id = 0 if label == 1 else 4
        output.append(
            {
                "trial": trial,
                "session": session,
                "step": step,
                "label": function_id,
                "request_bytes": request_bytes,
                "response_bytes": response_bytes,
                "latency_ns": response_ns - request_ns,
                "interarrival_ns": interarrival,
            }
        )
    _require({row["label"] for row in output} == {0, 4}, "session is missing a function class")
    return schedule, _context_rows(output)


def _context_rows(rows: Sequence[Mapping[str, object]]) -> list[AttackRow]:
    _require(bool(rows), "cannot normalize an empty invocation session")
    coordinates = {(row["trial"], row["session"]) for row in rows}
    _require(len(coordinates) == 1, "context normalization crossed session boundaries")
    latencies = np.asarray([row["latency_ns"] for row in rows], dtype=np.float64)
    _require(bool(np.all(np.isfinite(latencies))) and bool(np.all(latencies >= 0)), "invalid response latency")
    interarrivals = [int(row["interarrival_ns"]) for row in rows]
    _require(all(value >= 0 for value in interarrivals), "invalid request interarrival")
    median = float(np.median(latencies))
    mad = float(np.median(np.abs(latencies - median)))
    scale = max(1.0, 1.4826 * mad)

    order = sorted(range(len(latencies)), key=lambda index: (latencies[index], index))
    ranks = [0.0] * len(order)
    cursor = 0
    while cursor < len(order):
        end = cursor + 1
        latency = latencies[order[cursor]]
        while end < len(order) and latencies[order[end]] == latency:
            end += 1
        average_rank = ((cursor + 1) + end) / 2
        rank_fraction = average_rank / len(order)
        for index in range(cursor, end):
            ranks[order[index]] = rank_fraction
        cursor = end

    output = []
    for index, row in enumerate(rows):
        features = (
            float(row["request_bytes"]),
            float(row["response_bytes"]),
            float(np.log1p(latencies[index])),
            float((latencies[index] - median) / scale),
            float(np.log1p(interarrivals[index])),
            ranks[index],
        )
        _require(all(math.isfinite(value) for value in features), "non-finite attack feature")
        output.append(
            AttackRow(
                int(row["trial"]),
                int(row["session"]),
                int(row["step"]),
                int(row["label"]),
                features,
            )
        )
    return output


def _bootstrap(values: Sequence[float]) -> list[float]:
    samples = np.asarray(values, dtype=np.float64)
    _require(samples.shape == (FROZEN_CONFIG["trials"],), "bootstrap input must contain 30 trials")
    rng = np.random.default_rng(20261221)
    draws = rng.choice(samples, (5000, len(samples)), replace=True)
    return [float(value) for value in np.quantile(draws.mean(axis=1), [0.025, 0.975])]


def _evaluate_mode(mode: str, rows: Sequence[AttackRow]) -> tuple[dict, list[dict], list[dict]]:
    train = [row for row in rows if row.session < 2]
    test = [row for row in rows if row.session >= 2]
    train_x = np.asarray([row.features for row in train], dtype=np.float64)
    train_y = np.asarray([row.label for row in train], dtype=np.int64)
    test_x = np.asarray([row.features for row in test], dtype=np.float64)
    test_y = np.asarray([row.label for row in test], dtype=np.int64)
    _require(train_x.ndim == 2 and train_x.shape[1] == 6, "training feature matrix shape differs")
    _require(test_x.ndim == 2 and test_x.shape[1] == 6, "test feature matrix shape differs")
    _require(set(np.unique(train_y)) == {0, 4}, "training split is missing a class")
    model = RandomForestClassifier(
        n_estimators=500,
        max_depth=6,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=20261220,
        n_jobs=1,
    )
    model.fit(train_x, train_y)
    zero_index = int(np.flatnonzero(model.classes_ == 0)[0])
    scores = model.predict_proba(test_x)[:, zero_index]
    predictions = np.where(scores >= 0.5, 0, 4)

    indexes_by_trial: dict[int, list[int]] = defaultdict(list)
    for index, row in enumerate(test):
        indexes_by_trial[row.trial].append(index)
    trial_rows = []
    for trial in sorted(indexes_by_trial):
        indexes = indexes_by_trial[trial]
        truth = test_y[indexes]
        trial_scores = scores[indexes]
        trial_predictions = predictions[indexes]
        counts = Counter(int(value) for value in truth)
        _require(set(counts) == {0, 4}, f"mode {mode} trial {trial} is missing a class")
        trial_rows.append(
            {
                "trial": trial,
                "test_observations": len(indexes),
                "class_counts": {"0": counts[0], "4": counts[4]},
                "roc_auc": float(roc_auc_score(truth == 0, trial_scores)),
                "balanced_accuracy": float(balanced_accuracy_score(truth, trial_predictions)),
                "raw_accuracy": float(np.mean(truth == trial_predictions)),
                "majority_accuracy": float(max(counts.values()) / len(truth)),
            }
        )

    train_counts = Counter(int(value) for value in train_y)
    test_counts = Counter(int(value) for value in test_y)
    metrics = {
        "mode": mode,
        "train_observations": len(train),
        "test_observations": len(test),
        "train_class_counts": {"0": train_counts[0], "4": train_counts[4]},
        "test_class_counts": {"0": test_counts[0], "4": test_counts[4]},
        "bootstrap_resamples": 5000,
        "per_trial": trial_rows,
    }
    for metric_name in ("roc_auc", "balanced_accuracy", "raw_accuracy", "majority_accuracy"):
        values = [row[metric_name] for row in trial_rows]
        metrics[f"mean_{metric_name}"] = float(np.mean(values))
        metrics[f"{metric_name}_ci95"] = _bootstrap(values)

    attacker_rows = [
        {
            "mode": mode,
            "trial": row.trial,
            "session": row.session,
            "step": row.step,
            "score_function_0": float(score),
            "predicted_function": int(prediction),
        }
        for row, score, prediction in zip(test, scores, predictions, strict=True)
    ]
    private_rows = [
        {
            "mode": mode,
            "trial": row.trial,
            "session": row.session,
            "step": row.step,
            "true_function": row.label,
        }
        for row in test
    ]
    return metrics, attacker_rows, private_rows


def _replay(
    raw_collections: Mapping[str, Mapping[str, Sequence[AttackRow]]],
    *,
    include_targets: bool = True,
) -> tuple[dict, dict, list[dict], list[dict]]:
    metrics_by_mode = {}
    predictions = []
    private_labels = []
    for mode in "AB":
        metrics, mode_predictions, mode_labels = _evaluate_mode(mode, raw_collections["control"][mode])
        metrics_by_mode[mode] = metrics
        predictions.extend(mode_predictions)
        private_labels.extend(mode_labels)

    gates = {}
    for mode in "AB":
        metric = metrics_by_mode[mode]
        mean_auc = metric["mean_roc_auc"]
        lower = metric["roc_auc_ci95"][0]
        gates[mode] = {
            "mean_roc_auc": mean_auc,
            "lower_roc_auc_ci95": lower,
            "minimum_mean_roc_auc": 0.70,
            "minimum_lower_roc_auc_ci95_exclusive": 0.50,
            "passed": mean_auc >= 0.70 and lower > 0.50,
        }
    controls_passed = all(gate["passed"] for gate in gates.values())
    if controls_passed and include_targets:
        _require("protected" in raw_collections, "protected observations are required after controls pass")
        for mode in "CDEFG":
            metrics, mode_predictions, mode_labels = _evaluate_mode(
                mode, raw_collections["protected"][mode]
            )
            metrics_by_mode[mode] = metrics
            predictions.extend(mode_predictions)
            private_labels.extend(mode_labels)

    control_report = {
        "version": 1,
        "phase": "positive_controls",
        "config": dict(FROZEN_CONFIG),
        "mode_selection": ["A", "B"],
        "feature_names": list(FEATURE_NAMES),
        "positive_controls_passed": controls_passed,
        "positive_control_gates": gates,
        "protected_scoring": "not_in_control_phase" if controls_passed else "omitted_control_failure",
        "metrics_by_mode": {mode: metrics_by_mode[mode] for mode in "AB"},
        "attack": {
            "classifier": "RandomForestClassifier",
            "n_estimators": 500,
            "max_depth": 6,
            "min_samples_leaf": 2,
            "class_weight": "balanced",
            "n_jobs": 1,
            "model_seed": 20261220,
            "positive_class": 0,
            "classification_threshold": 0.5,
            "bootstrap_resamples": 5000,
            "bootstrap_seed": 20261221,
            "bootstrap_unit": "trial",
            "training_sessions": "0..1",
            "testing_sessions": "2..3",
        },
    }
    final_report = dict(control_report)
    final_report["phase"] = "final"
    final_report["protected_scoring"] = "performed" if controls_passed else "omitted_control_failure"
    if controls_passed and include_targets:
        final_report["mode_selection"] = list(MODES)
        final_report["metrics_by_mode"] = metrics_by_mode
    return control_report, final_report, predictions, private_labels


def _check_analysis_directory(
    directory: Path,
    recorded_manifest: object,
    expected_report: Mapping[str, object],
    expected_predictions: Sequence[Mapping[str, object]],
    expected_labels: Sequence[Mapping[str, object]],
    name: str,
) -> dict:
    _require(directory.is_dir() and not directory.is_symlink(), f"{name} directory is missing")
    manifest = _manifest(directory)
    _same_json(manifest, recorded_manifest, f"{name} analysis manifest")
    _require(
        {entry["path"] for entry in manifest["files"]}
        == {"report.json", "predictions.jsonl", "private-labels.jsonl"},
        f"{name} analysis has unexpected files",
    )
    report = _read_json_object(directory / "report.json")
    _same_json(expected_report, report, f"{name} report")
    predictions = _read_jsonl(directory / "predictions.jsonl")
    labels = _read_jsonl(directory / "private-labels.jsonl")
    for row in predictions:
        _require(
            set(row)
            == {"mode", "trial", "session", "step", "score_function_0", "predicted_function"},
            f"{name} attacker prediction contains private or unexpected fields",
        )
    for row in labels:
        _require(
            set(row) == {"mode", "trial", "session", "step", "true_function"},
            f"{name} private label row has an unexpected shape",
        )
    _same_json(list(expected_predictions), predictions, f"{name} predictions")
    _same_json(list(expected_labels), labels, f"{name} private labels")
    return report


def _verify_control_outputs(
    bundle: Path,
    document: Mapping[str, object],
    provenance: Mapping[str, object],
) -> dict:
    control_schedules, control_file_count, control_rows = _check_collection(
        bundle, document, "control", "AB", provenance
    )
    phases = document.get("phases")
    _require(isinstance(phases, Mapping), "experiment phases are missing")
    control_analysis = phases.get("control_analysis")
    _require(
        isinstance(control_analysis, Mapping)
        and control_analysis.get("status") == "complete",
        "control analysis did not complete",
    )
    _require(
        control_analysis.get("report_sha256") == _sha256(bundle / "control-gate.json"),
        "control gate report hash mismatch",
    )
    _check_logless_analysis_manifest(
        bundle / "control-analysis", control_analysis.get("analysis_manifest"), "control"
    )

    # Reconstruct from raw observer events before opening saved predictions.
    control_rows_by_mode = {"control": control_rows}
    control_report, _, predictions, labels = _replay(
        control_rows_by_mode, include_targets=False
    )
    saved_report = _read_json_object(bundle / "control-analysis" / "report.json")
    _same_json(control_report, saved_report, "control analysis report")
    _same_json(
        control_report,
        _read_json_object(bundle / "control-gate.json"),
        "control gate report",
    )
    _check_saved_rows(bundle / "control-analysis", predictions, labels, "control")
    passed = control_report["positive_controls_passed"]
    _require(
        document.get("positive_controls_passed") is passed,
        "bundle control summary differs from raw replay",
    )
    _require(
        control_analysis.get("positive_controls_passed") is passed,
        "control-analysis gate summary differs from raw replay",
    )
    _check_analysis_directory(
        bundle / "control-analysis",
        control_analysis.get("analysis_manifest"),
        control_report,
        predictions,
        labels,
        "control",
    )
    return {
        "schedules": control_schedules,
        "file_count": control_file_count,
        "rows": control_rows,
        "report": control_report,
        "predictions": predictions,
        "labels": labels,
        "passed": passed,
    }


def _parse_utc(value: object, name: str) -> datetime:
    _require(isinstance(value, str), f"{name} timestamp is missing")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise BundleVerificationError(f"invalid {name} timestamp") from error
    _require(parsed.tzinfo is not None, f"{name} timestamp has no timezone")
    return parsed.astimezone(timezone.utc)


def _validate_bundle(config: Mapping[str, object], bundle: Path) -> dict:
    _require(bundle.is_dir() and not bundle.is_symlink(), "bundle root is not a real directory")
    document = _read_json_object(bundle / "experiment.json")
    _require(type(document.get("version")) is int and document["version"] == 1, "unsupported bundle version")
    _same_json(dict(config), document.get("config"), "bundle experiment config")
    bundle_config = _read_json_object(bundle / "config.json", limit=4096)
    _same_json(dict(config), bundle_config, "bundle config file")
    _require(_sha256(bundle / "config.json") == document.get("config_sha256"), "bundle config hash mismatch")
    provenance = _check_provenance(bundle, document)

    phases = document.get("phases")
    _require(isinstance(phases, Mapping), "experiment phases are missing")
    control_evidence = _verify_control_outputs(bundle, document, provenance)
    control_schedules = control_evidence["schedules"]
    control_file_count = control_evidence["file_count"]
    control_rows = control_evidence["rows"]
    control_report = control_evidence["report"]
    control_predictions = control_evidence["predictions"]
    control_labels = control_evidence["labels"]
    controls_passed = control_evidence["passed"]
    control_analysis = phases["control_analysis"]
    controls_only = {"control": control_rows}

    control_verification_phase = phases.get("control_verification")
    _require(
        isinstance(control_verification_phase, Mapping)
        and control_verification_phase.get("status") == "complete",
        "independent control gate verification is missing",
    )
    control_receipt_path = bundle / "control-verification.json"
    _require(
        control_verification_phase.get("receipt_sha256") == _sha256(control_receipt_path),
        "independent control verification receipt hash mismatch",
    )
    control_receipt = _read_json_object(control_receipt_path)
    _require(
        control_receipt.get("status") == "verified"
        and control_receipt.get("positive_controls_passed") is controls_passed
        and control_receipt.get("control_report_sha256") == _sha256(bundle / "control-gate.json")
        and control_receipt.get("control_manifest_sha256") == _sha256(bundle / "control-raw-manifest.json"),
        "independent control receipt differs from the raw replay",
    )
    _require(
        control_verification_phase.get("receipt_file") == "control-verification.json",
        "control verification receipt filename differs",
    )
    _require(
        control_verification_phase.get("positive_controls_passed") is controls_passed,
        "control verification phase reports a different gate",
    )
    control_verification_started = _parse_utc(
        control_verification_phase.get("started_utc"), "control verification start"
    )
    control_verified_at = _parse_utc(
        control_verification_phase.get("completed_utc"), "control verification completion"
    )
    control_receipt_time = _parse_utc(
        control_receipt.get("verified_utc"), "independent control receipt"
    )
    _require(
        control_verification_started <= control_receipt_time <= control_verified_at,
        "control verification receipt time is outside its recorded phase",
    )

    protected_root = bundle / "protected-raw"
    has_protected = protected_root.exists() or protected_root.is_symlink()
    protected_manifest_path = bundle / "protected-raw-manifest.json"
    protected_phase_present = "protected_collection" in phases
    if not controls_passed:
        _require(document.get("status") == "stopped_control_failure", "failed positive controls did not stop the experiment")
        _require(
            not has_protected
            and not protected_manifest_path.exists()
            and not protected_manifest_path.is_symlink()
            and not protected_phase_present,
            "protected data exists after a failed control gate",
        )
        _require(
            set(phases)
            == {"control_collection", "control_analysis", "control_verification", "final_analysis"},
            "control-only bundle has unexpected phases",
        )
        expected_modes = ["A", "B"]
        expected_file_count = control_file_count
        expected_predictions = control_predictions
        expected_labels = control_labels
        _, final_report, _, _ = _replay(controls_only, include_targets=False)
        receipt_status = "control_gate_failed"
        verified_modes = expected_modes
        protected_file_count = 0
    else:
        _require(document.get("status") == "final_evaluation_complete_pending_verification", "passing study is not awaiting independent verification")
        _require(has_protected and protected_manifest_path.is_file() and protected_phase_present, "passing controls lack protected collection")
        protected_schedules, protected_file_count, protected_rows = _check_collection(
            bundle, document, "protected", "CDEFG", provenance
        )
        _require(protected_schedules == control_schedules, "protected schedules differ from control schedules")
        raw_collections = {"control": control_rows, "protected": protected_rows}
        control_report, final_report, expected_predictions, expected_labels = _replay(
            raw_collections
        )
        _require(
            set(phases)
            == {
                "control_collection",
                "control_analysis",
                "control_verification",
                "protected_collection",
                "final_analysis",
            },
            "passing bundle has unexpected phases",
        )
        protected_phase = phases["protected_collection"]
        _require(
            _parse_utc(protected_phase.get("started_utc"), "protected collection start")
            >= control_verified_at,
            "protected collection started before independent control verification",
        )
        final_phase = phases.get("final_analysis")
        _require(isinstance(final_phase, Mapping) and final_phase.get("status") == "complete", "final analysis did not complete")
        _require(final_phase.get("positive_controls_passed") is True, "final analysis control gate differs")
        _require(final_phase.get("protected_scoring") == "performed", "final analysis omitted protected scoring")
        _check_logless_analysis_manifest(
            bundle / "final-analysis", final_phase.get("analysis_manifest"), "final"
        )
        expected_modes = list(MODES)
        expected_file_count = control_file_count + protected_file_count
        receipt_status = "verified"
        verified_modes = expected_modes

    expected_bundle_entries = {
        "config.json",
        "experiment.json",
        "provenance",
        "control-raw",
        "control-raw-manifest.json",
        "control-collection.stdout.txt",
        "control-collection.stderr.txt",
        "control-analysis",
        "control-gate.json",
        "control-verification.json",
        "final-analysis",
    }
    if controls_passed:
        expected_bundle_entries.update(
            {
                "protected-raw",
                "protected-raw-manifest.json",
                "protected-collection.stdout.txt",
                "protected-collection.stderr.txt",
            }
        )
    _require(
        {item.name for item in bundle.iterdir()} == expected_bundle_entries,
        "bundle root contains missing or unexpected entries",
    )

    _check_analysis_directory(
        bundle / "control-analysis",
        control_analysis.get("analysis_manifest"),
        control_report,
        control_predictions,
        control_labels,
        "control",
    )
    final_phase = phases.get("final_analysis")
    _require(isinstance(final_phase, Mapping) and final_phase.get("status") == "complete", "final evaluation metadata is missing")
    _require(
        _parse_utc(final_phase.get("started_utc"), "final analysis start")
        >= control_verified_at,
        "final analysis started before independent control verification",
    )
    _require(
        final_phase.get("positive_controls_passed") is controls_passed,
        "final analysis control gate differs from raw replay",
    )
    _require(
        final_phase.get("protected_scoring")
        == ("performed" if controls_passed else "omitted_control_failure"),
        "final analysis protected-scoring state differs",
    )
    nested_controls = bundle / "final-analysis" / "controls"
    _same_json(
        control_report,
        _read_json_object(nested_controls / "report.json"),
        "final analysis nested control report",
    )
    _check_saved_rows(
        nested_controls,
        control_predictions,
        control_labels,
        "final nested controls",
    )
    final_report_path = bundle / "final-analysis" / "report.json"
    _require(
        final_phase.get("report_sha256") == _sha256(final_report_path),
        "final analysis report hash mismatch",
    )
    final_manifest = _manifest(bundle / "final-analysis")
    _same_json(final_manifest, final_phase.get("analysis_manifest"), "final analysis manifest")
    _same_json(final_report, _read_json_object(final_report_path), "final analysis report")
    final_predictions = _read_jsonl(bundle / "final-analysis" / "predictions.jsonl")
    final_labels = _read_jsonl(bundle / "final-analysis" / "private-labels.jsonl")
    for row in final_predictions:
        _require(
            set(row)
            == {"mode", "trial", "session", "step", "score_function_0", "predicted_function"},
            "final attacker prediction contains private or unexpected fields",
        )
    _same_json(expected_predictions, final_predictions, "final attacker predictions")
    _same_json(expected_labels, final_labels, "final private labels")

    return {
        "status": receipt_status,
        "verified_modes": verified_modes,
        "positive_controls_passed": controls_passed,
        "raw_file_count": expected_file_count,
        "control_raw_file_count": control_file_count,
        "protected_raw_file_count": protected_file_count,
        "session_count": len(control_schedules) * (2 if not controls_passed else 7),
        "prediction_count": len(expected_predictions),
        "mean_roc_auc_by_mode": {
            mode: final_report["metrics_by_mode"][mode]["mean_roc_auc"]
            for mode in final_report["mode_selection"]
        },
        "source_commit": provenance["source_commit"],
        "source_hash_count": len(provenance["source_hashes"]),
        "binary_sha256": provenance["binary_sha256"],
        "config_sha256": document["config_sha256"],
    }


def _check_logless_analysis_manifest(directory: Path, recorded: object, name: str) -> None:
    _require(directory.is_dir() and not directory.is_symlink(), f"{name} analysis output is missing")
    actual = _manifest(directory)
    _same_json(actual, recorded, f"{name} analysis manifest")
    expected_paths = {"report.json", "predictions.jsonl", "private-labels.jsonl"}
    if name == "final":
        expected_paths.update(
            {
                "controls/report.json",
                "controls/predictions.jsonl",
                "controls/private-labels.jsonl",
            }
        )
    _require(
        {item["path"] for item in actual["files"]} == expected_paths,
        f"{name} analysis file set is incomplete",
    )


def _check_saved_rows(
    directory: Path,
    predictions: Sequence[Mapping[str, object]],
    labels: Sequence[Mapping[str, object]],
    name: str,
) -> None:
    saved_predictions = _read_jsonl(directory / "predictions.jsonl")
    saved_labels = _read_jsonl(directory / "private-labels.jsonl")
    _same_json(list(predictions), saved_predictions, f"{name} predictions")
    _same_json(list(labels), saved_labels, f"{name} private labels")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _write_new_receipt(path: Path, value: Mapping[str, object]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n"
    try:
        with path.open("x", encoding="utf-8", newline="\n") as destination:
            destination.write(encoded)
    except FileExistsError as error:
        raise BundleVerificationError("receipt path already exists; refusing overwrite") from error
    except OSError as error:
        raise BundleVerificationError(f"cannot write verification receipt: {path}") from error


def _validate_control_stage(config: Mapping[str, object], bundle: Path) -> dict:
    _require(bundle.is_dir() and not bundle.is_symlink(), "bundle root is not a real directory")
    document = _read_json_object(bundle / "experiment.json")
    _require(
        type(document.get("version")) is int and document["version"] == 1,
        "unsupported bundle version",
    )
    _same_json(dict(config), document.get("config"), "control-stage experiment config")
    _same_json(
        dict(config), _read_json_object(bundle / "config.json", limit=4096), "control-stage config file"
    )
    _require(
        _sha256(bundle / "config.json") == document.get("config_sha256"),
        "control-stage config hash mismatch",
    )
    _require(
        document.get("status") == "running_control_verification",
        "bundle is not at the control-verification boundary",
    )
    phases = document.get("phases")
    _require(
        isinstance(phases, Mapping)
        and set(phases) == {"control_collection", "control_analysis"},
        "control-stage bundle has unexpected phases",
    )
    for path_name in (
        "protected-raw",
        "protected-raw-manifest.json",
        "final-analysis",
        "control-verification.json",
    ):
        path = bundle / path_name
        _require(not path.exists() and not path.is_symlink(), "target data exists before control verification")
    expected_entries = {
        "config.json",
        "experiment.json",
        "provenance",
        "control-raw",
        "control-raw-manifest.json",
        "control-collection.stdout.txt",
        "control-collection.stderr.txt",
        "control-analysis",
        "control-gate.json",
    }
    _require(
        {item.name for item in bundle.iterdir()} == expected_entries,
        "control-stage bundle has missing or unexpected entries",
    )
    provenance = _check_provenance(bundle, document)
    evidence = _verify_control_outputs(bundle, document, provenance)
    return {
        "outcome": "controls_passed" if evidence["passed"] else "controls_failed",
        "positive_controls_passed": evidence["passed"],
        "control_file_count": evidence["file_count"],
        "mean_roc_auc_by_mode": {
            mode: evidence["report"]["metrics_by_mode"][mode]["mean_roc_auc"]
            for mode in ("A", "B")
        },
        "control_report_sha256": _sha256(bundle / "control-gate.json"),
        "control_manifest_sha256": _sha256(bundle / "control-raw-manifest.json"),
        "source_commit": provenance["source_commit"],
        "source_hash_count": len(provenance["source_hashes"]),
        "binary_sha256": provenance["binary_sha256"],
        "config_sha256": document["config_sha256"],
    }


def verify_control_phase(
    config: Mapping[str, object] | Path | str,
    bundle_root: Path,
    receipt_path: Path,
) -> dict:
    """Independently gate target collection from the completed A/B controls."""
    receipt = Path(receipt_path)
    if receipt.exists() or receipt.is_symlink():
        raise BundleVerificationError("receipt path already exists; refusing overwrite")
    started = _utc_now()
    try:
        frozen = _config_argument(config)
        result = _validate_control_stage(frozen, Path(bundle_root))
        payload = {
            "version": 1,
            "status": "verified",
            "verified_utc": _utc_now(),
            "started_utc": started,
            "bundle_root": str(Path(bundle_root).resolve()),
            "verifier_sha256": _sha256(Path(__file__)),
            **result,
        }
    except (BundleVerificationError, OSError) as error:
        failure = (
            error
            if isinstance(error, BundleVerificationError)
            else BundleVerificationError(f"bundle filesystem error: {error}")
        )
        payload = {
            "version": 1,
            "status": "rejected",
            "verified_utc": _utc_now(),
            "started_utc": started,
            "bundle_root": str(Path(bundle_root).resolve()),
            "verifier_sha256": _sha256(Path(__file__)),
            "error": str(failure),
        }
        try:
            _write_new_receipt(receipt, payload)
        except BundleVerificationError:
            raise
        if failure is error:
            raise
        raise failure from error
    _write_new_receipt(receipt, payload)
    return payload


def verify_bundle(
    config: Mapping[str, object] | Path | str,
    bundle_root: Path,
    receipt_path: Path,
) -> dict:
    """Verify a complete stopped or passing study and preserve one receipt.

    On invalid evidence, a rejected receipt is written to a new path and a
    ``BundleVerificationError`` is raised. Existing receipts are never
    overwritten. Saved model predictions are read only after feature, model,
    and metric reconstruction from raw traces has completed.
    """
    receipt = Path(receipt_path)
    if receipt.exists() or receipt.is_symlink():
        raise BundleVerificationError("receipt path already exists; refusing overwrite")
    started = _utc_now()
    try:
        frozen = _config_argument(config)
        result = _validate_bundle(frozen, Path(bundle_root))
        outcome = result.pop("status")
        payload = {
            "version": 1,
            "status": "verified",
            "outcome": outcome,
            "verified_utc": _utc_now(),
            "started_utc": started,
            "bundle_root": str(Path(bundle_root).resolve()),
            "verifier_sha256": _sha256(Path(__file__)),
            **result,
        }
    except (BundleVerificationError, OSError) as error:
        failure = (
            error
            if isinstance(error, BundleVerificationError)
            else BundleVerificationError(f"bundle filesystem error: {error}")
        )
        payload = {
            "version": 1,
            "status": "rejected",
            "verified_utc": _utc_now(),
            "started_utc": started,
            "bundle_root": str(Path(bundle_root).resolve()),
            "verifier_sha256": _sha256(Path(__file__)),
            "error": str(failure),
        }
        try:
            _write_new_receipt(receipt, payload)
        except BundleVerificationError:
            raise
        if failure is error:
            raise
        raise failure from error
    _write_new_receipt(receipt, payload)
    return payload


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("bundle_root", type=Path)
    parser.add_argument("new_receipt", type=Path)
    args = parser.parse_args(argv)
    try:
        result = verify_bundle(args.config, args.bundle_root, args.new_receipt)
    except (BundleVerificationError, OSError) as error:
        print(f"bundle rejected: {error}", file=sys.stderr)
        return 2
    print(
        json.dumps(
            {
                "receipt": str(args.new_receipt.resolve()),
                "status": result["status"],
                "verified_modes": result["verified_modes"],
                "positive_controls_passed": result["positive_controls_passed"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

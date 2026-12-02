import hashlib
import importlib.metadata
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from research.analysis import socket_invocation_attack as analysis
from research.analysis.verify_socket_invocation_bundle import (
    BundleVerificationError,
    _utc_now,
    verify_bundle,
    verify_control_phase,
)
from research.tests.test_socket_invocation_attack import LABELS, write_session


MODES = "ABCDEFG"
SOURCE_INPUTS = (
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


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_json(path, value):
    Path(path).write_text(
        json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )


def file_manifest(directory):
    files = []
    for path in sorted(Path(directory).rglob("*")):
        if path.is_file():
            files.append(
                {
                    "path": path.relative_to(directory).as_posix(),
                    "size_bytes": path.stat().st_size,
                    "sha256": sha256(path),
                }
            )
    return {"files": files, "file_count": len(files)}


def write_collection(directory, modes, signal):
    directory.mkdir(parents=True)
    write_json(directory / "config.json", analysis.FROZEN_CONFIG)
    write_json(directory / "mode-selection.json", {"version": 1, "modes": list(modes)})
    (directory / "metrics.jsonl").write_text('{"fixture":"metrics"}\n', encoding="utf-8")
    for mode in modes:
        for trial in range(analysis.FROZEN_CONFIG["trials"]):
            for session in range(analysis.FROZEN_CONFIG["sessions"]):
                session_path = directory / mode / f"{trial}-{session}"
                write_session(
                    session_path,
                    mode,
                    labels=sorted_labels(trial, session),
                    timing_signal=signal,
                )
                for name in (
                    "observer.jsonl",
                    "storage-observer.jsonl",
                    "private.jsonl",
                ):
                    (session_path / name).write_text(
                        json.dumps({"fixture": name}, sort_keys=True) + "\n",
                        encoding="utf-8",
                    )


def sorted_labels(trial, session):
    import random

    labels = list(LABELS)
    random.Random(trial * 4 + session).shuffle(labels)
    return labels


def collect_phase(bundle, name, modes):
    from datetime import datetime, timedelta, timezone

    collection = bundle / ("control-raw" if name == "control" else "protected-raw")
    manifest = file_manifest(collection)
    manifest_name = f"{name}-raw-manifest.json"
    write_json(bundle / manifest_name, manifest)
    logs = {}
    for stream in ("stdout", "stderr"):
        log_name = f"{name}-collection.{stream}.txt"
        (bundle / log_name).write_text("synthetic fixture\n", encoding="utf-8")
        logs[f"{stream}_file"] = log_name
        logs[f"{stream}_sha256"] = sha256(bundle / log_name)
    started = datetime.now(timezone.utc)
    return {
        "phase": f"{name}_collection",
        "started_utc": started.isoformat().replace("+00:00", "Z"),
        "completed_utc": (started + timedelta(seconds=1)).isoformat().replace(
            "+00:00", "Z"
        ),
        "command": [
            "/external/target/release/oblivion-harness",
            "system-tcp",
            "/external/frozen-config.json",
            str(collection),
            ",".join(modes),
        ],
        "mode_selection": list(modes),
        "timeout_seconds": 3600,
        "working_directory": "/synthetic/repository",
        "output_directory": collection.name,
        "exit_code": 0,
        "status": "complete",
        "error": None,
        **logs,
        "raw_manifest_file": manifest_name,
        "raw_manifest": manifest,
    }


def add_snapshot_provenance(bundle):
    provenance_dir = bundle / "provenance"
    source_root = provenance_dir / "source"
    source_hashes = {}
    for relative in SOURCE_INPUTS:
        path = source_root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"synthetic tracked source {relative}\n", encoding="utf-8")
        source_hashes[relative] = sha256(path)
    binary = provenance_dir / "oblivion-harness"
    binary.write_bytes(b"synthetic harness bytes\n")
    packages = {}
    for distribution in ("numpy", "scipy", "scikit-learn", "cryptography"):
        packages[distribution] = importlib.metadata.version(distribution)
    return {
        "source_commit": "0" * 40,
        "source_hashes": source_hashes,
        "source_dirty_paths": [],
        "harness_binary_path": "/external/target/release/oblivion-harness",
        "binary_sha256": sha256(binary),
        "source_snapshot_directory": "provenance/source",
        "bundle_harness_binary": "provenance/oblivion-harness",
        "environment": {
            "python": __import__("platform").python_version(),
            "python_implementation": __import__("platform").python_implementation(),
            "packages": packages,
            "os": "synthetic test host",
            "machine": "test",
            "processor": "test",
            "logical_cpu_count": 1,
            "load_average_1_5_15": [0.0, 0.0, 0.0],
            "rustc": "rustc test fixture",
        },
    }


def make_bundle(bundle, controls_pass):
    bundle.mkdir(parents=True)
    config_path = bundle / "config.json"
    config_path.write_text(
        json.dumps(analysis.FROZEN_CONFIG, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    write_collection(
        bundle / "control-raw",
        "AB",
        "class" if controls_pass else "constant",
    )
    controls = analysis.analyze_controls(
        analysis.FROZEN_CONFIG,
        bundle / "control-raw",
        bundle / "control-analysis",
    )
    write_json(bundle / "control-gate.json", controls)

    phases = {
        "control_collection": collect_phase(bundle, "control", "AB"),
        "control_analysis": {
            "started_utc": "2026-12-01T00:01:00Z",
            "completed_utc": "2026-12-01T00:02:00Z",
            "status": "complete",
            "error": None,
            "positive_controls_passed": controls["positive_controls_passed"],
            "report_sha256": sha256(bundle / "control-gate.json"),
            "analysis_manifest": file_manifest(bundle / "control-analysis"),
        },
    }
    provenance = add_snapshot_provenance(bundle)
    config_hash = sha256(config_path)
    experiment = {
        "version": 1,
        "status": "running_control_verification",
        "started_utc": phases["control_collection"]["started_utc"],
        "config": analysis.FROZEN_CONFIG,
        "config_sha256": config_hash,
        "provenance": provenance,
        "phases": phases,
        "positive_controls_passed": controls["positive_controls_passed"],
    }
    write_json(bundle / "experiment.json", experiment)
    control_receipt = verify_control_phase(
        analysis.FROZEN_CONFIG,
        bundle,
        bundle / "control-verification.json",
    )
    phases["control_verification"] = {
        "started_utc": control_receipt["started_utc"],
        "completed_utc": _utc_now(),
        "status": "complete",
        "error": None,
        "positive_controls_passed": control_receipt["positive_controls_passed"],
        "receipt_file": "control-verification.json",
        "receipt_sha256": sha256(bundle / "control-verification.json"),
    }
    experiment["phases"] = phases
    protected_path = None
    if controls_pass:
        experiment["status"] = "running_protected_collection"
        write_json(bundle / "experiment.json", experiment)
        protected_path = bundle / "protected-raw"
        write_collection(protected_path, "CDEFG", "class")
        phases["protected_collection"] = collect_phase(bundle, "protected", "CDEFG")
        experiment["phases"] = phases
    experiment["status"] = "running_final_analysis"
    write_json(bundle / "experiment.json", experiment)
    final_started = _utc_now()
    final = analysis.analyze_final(
        analysis.FROZEN_CONFIG, bundle / "control-raw", protected_path, bundle / "final-analysis"
    )
    phases["final_analysis"] = {
        "started_utc": final_started,
        "completed_utc": _utc_now(),
        "status": "complete",
        "error": None,
        "positive_controls_passed": controls["positive_controls_passed"],
        "protected_scoring": final["protected_scoring"],
        "report_sha256": sha256(bundle / "final-analysis" / "report.json"),
        "analysis_manifest": file_manifest(bundle / "final-analysis"),
    }

    experiment["status"] = (
        "final_evaluation_complete_pending_verification"
        if controls_pass
        else "stopped_control_failure"
    )
    experiment["completed_utc"] = phases["final_analysis"]["completed_utc"]
    write_json(bundle / "experiment.json", experiment)
    return bundle


def refresh_manifest(bundle, phase_name):
    output_name = "control-raw" if phase_name == "control" else "protected-raw"
    output = bundle / output_name
    manifest = file_manifest(output)
    manifest_name = f"{phase_name}-raw-manifest.json"
    write_json(bundle / manifest_name, manifest)
    experiment_path = bundle / "experiment.json"
    experiment = json.loads(experiment_path.read_text(encoding="utf-8"))
    phase = experiment["phases"][f"{phase_name}_collection"]
    phase["raw_manifest"] = manifest
    write_json(experiment_path, experiment)


def rewrite_jsonl(path, rows):
    path.write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
    )


class SocketInvocationBundleVerifierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        root = Path(cls.temporary.name)
        cls.passing_template = make_bundle(root / "passing-template", True)
        cls.failing_template = make_bundle(root / "failing-template", False)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def copy_bundle(self, template, name):
        destination = self.root / name
        shutil.copytree(template, destination)
        return destination

    def test_replays_passing_bundle_and_writes_receipt(self):
        bundle = self.copy_bundle(self.passing_template, "valid")
        receipt = bundle / "independent-verification.json"

        result = verify_bundle(analysis.FROZEN_CONFIG, bundle, receipt)

        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["verified_modes"], list(MODES))
        self.assertEqual(result["raw_file_count"], 4206)
        self.assertEqual(result["session_count"], 840)
        self.assertEqual(result["prediction_count"], 30 * 2 * (5 * 8 + 2 * 16))
        self.assertTrue(receipt.is_file())

    def test_control_only_failed_gate_is_verified_as_a_stopped_outcome(self):
        bundle = self.copy_bundle(self.failing_template, "valid-control-stop")

        result = verify_bundle(
            analysis.FROZEN_CONFIG,
            bundle,
            bundle / "independent-verification.json",
        )

        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["outcome"], "control_gate_failed")
        self.assertFalse(result["positive_controls_passed"])
        self.assertEqual(result["verified_modes"], ["A", "B"])
        self.assertEqual(result["session_count"], 240)

    def test_raw_hash_change_is_rejected(self):
        bundle = self.copy_bundle(self.passing_template, "raw-tamper")
        raw = bundle / "control-raw/A/0-0/socket-observer.jsonl"
        raw.write_text(raw.read_text(encoding="utf-8") + "\n", encoding="utf-8")

        with self.assertRaisesRegex(BundleVerificationError, "raw manifest"):
            verify_bundle(
                analysis.FROZEN_CONFIG,
                bundle,
                bundle / "rejected-raw.json",
            )
        receipt = json.loads((bundle / "rejected-raw.json").read_text(encoding="utf-8"))
        self.assertEqual(receipt["status"], "rejected")

    def test_provenance_root_symlink_is_rejected(self):
        bundle = self.copy_bundle(self.passing_template, "linked-provenance")
        external = self.root / "external-provenance"
        (bundle / "provenance").rename(external)
        (bundle / "provenance").symlink_to(external, target_is_directory=True)

        with self.assertRaisesRegex(BundleVerificationError, "provenance root.*symbolic link"):
            verify_bundle(
                analysis.FROZEN_CONFIG,
                bundle,
                bundle / "rejected-provenance-link.json",
            )
        receipt = json.loads(
            (bundle / "rejected-provenance-link.json").read_text(encoding="utf-8")
        )
        self.assertEqual(receipt["status"], "rejected")

    def test_unpaired_control_schedules_are_rejected(self):
        bundle = self.copy_bundle(self.passing_template, "unpaired-schedules")
        labels = sorted_labels(0, 0)
        first = labels.index(1)
        second = labels.index(2)
        labels[first], labels[second] = labels[second], labels[first]
        write_session(
            bundle / "control-raw/B/0-0",
            "B",
            labels=labels,
            timing_signal="class",
        )
        refresh_manifest(bundle, "control")

        with self.assertRaisesRegex(BundleVerificationError, "schedules are not paired"):
            verify_bundle(
                analysis.FROZEN_CONFIG,
                bundle,
                bundle / "rejected-unpaired.json",
            )

    def test_body_bytes_are_not_model_features(self):
        bundle = self.copy_bundle(self.passing_template, "body-only-change")
        raw = bundle / "protected-raw/G/0-0/socket-observer.jsonl"
        events = [json.loads(line) for line in raw.read_text(encoding="utf-8").splitlines()]
        for event in events:
            event["frame"] = [255 - value for value in event["frame"]]
        rewrite_jsonl(raw, events)
        refresh_manifest(bundle, "protected")

        receipt = bundle / "verified-body-change.json"
        result = verify_bundle(analysis.FROZEN_CONFIG, bundle, receipt)

        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["prediction_count"], 30 * 2 * (5 * 8 + 2 * 16))

    def test_non_socket_diagnostics_are_not_model_features(self):
        bundle = self.copy_bundle(self.passing_template, "diagnostic-only-change")
        (bundle / "protected-raw/metrics.jsonl").write_text(
            '{"mode":"G","active":true,"fixture":"private diagnostic"}\n',
            encoding="utf-8",
        )
        (bundle / "protected-raw/G/0-0/observer.jsonl").write_text(
            '{"registry_index":4,"fixture":"server observer"}\n',
            encoding="utf-8",
        )
        (bundle / "protected-raw/G/0-0/private.jsonl").write_text(
            '{"execution_ns":987654321,"fixture":"private trace"}\n',
            encoding="utf-8",
        )
        refresh_manifest(bundle, "protected")

        result = verify_bundle(
            analysis.FROZEN_CONFIG,
            bundle,
            bundle / "verified-diagnostic-only-change.json",
        )

        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["mean_roc_auc_by_mode"], {mode: 1.0 for mode in MODES})

    def test_missing_non_socket_trace_is_rejected(self):
        bundle = self.copy_bundle(self.passing_template, "missing-auxiliary")
        (bundle / "protected-raw/G/0-0/private.jsonl").unlink()
        refresh_manifest(bundle, "protected")

        with self.assertRaisesRegex(BundleVerificationError, "unexpected entries"):
            verify_bundle(
                analysis.FROZEN_CONFIG,
                bundle,
                bundle / "rejected-missing-auxiliary.json",
            )

    def test_truth_label_or_feature_contaminated_prediction_is_rejected(self):
        bundle = self.copy_bundle(self.passing_template, "prediction-contamination")
        predictions_path = bundle / "final-analysis/predictions.jsonl"
        predictions = [
            json.loads(line)
            for line in predictions_path.read_text(encoding="utf-8").splitlines()
        ]
        labels = [
            json.loads(line)
            for line in (bundle / "final-analysis/private-labels.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        index = 0
        predictions[index]["predicted_function"] = (
            4 if predictions[index]["predicted_function"] == 0 else 0
        )
        predictions[index]["true_function"] = labels[index]["true_function"]
        rewrite_jsonl(predictions_path, predictions)
        experiment = json.loads((bundle / "experiment.json").read_text(encoding="utf-8"))
        experiment["phases"]["final_analysis"]["analysis_manifest"] = file_manifest(
            bundle / "final-analysis"
        )
        write_json(bundle / "experiment.json", experiment)

        with self.assertRaises(BundleVerificationError):
            verify_bundle(
                analysis.FROZEN_CONFIG,
                bundle,
                bundle / "rejected-prediction.json",
            )

    def test_protected_data_after_failed_controls_is_rejected(self):
        bundle = self.copy_bundle(self.failing_template, "stopped-with-targets")
        write_collection(bundle / "protected-raw", "CDEFG", "class")
        refresh_manifest(bundle, "control")

        with self.assertRaisesRegex(BundleVerificationError, "failed control gate"):
            verify_bundle(
                analysis.FROZEN_CONFIG,
                bundle,
                bundle / "rejected-stop-rule.json",
            )

    def test_missing_protected_mode_after_passing_controls_is_rejected(self):
        bundle = self.copy_bundle(self.passing_template, "missing-target")
        shutil.rmtree(bundle / "protected-raw/G")
        refresh_manifest(bundle, "protected")

        with self.assertRaisesRegex(BundleVerificationError, "missing mode G"):
            verify_bundle(
                analysis.FROZEN_CONFIG,
                bundle,
                bundle / "rejected-missing-mode.json",
            )

    def test_receipt_path_is_never_overwritten(self):
        bundle = self.copy_bundle(self.passing_template, "existing-receipt")
        receipt = bundle / "independent-verification.json"
        receipt.write_text("preserve\n", encoding="utf-8")

        with self.assertRaises(BundleVerificationError):
            verify_bundle(analysis.FROZEN_CONFIG, bundle, receipt)

        self.assertEqual(receipt.read_text(encoding="utf-8"), "preserve\n")


if __name__ == "__main__":
    unittest.main()

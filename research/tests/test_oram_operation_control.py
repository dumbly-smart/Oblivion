"""Checks the operation-revealing direct control: reads skip the write-back.

The test runs the release `oram-control` example in a new directory and checks
the raw output. It requires ORAM_CONTROL_BINARY (set by scripts/validate.py) or
the default release path.
"""
import json
import os
import subprocess
import tempfile
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BINARY = Path(os.environ.get('ORAM_CONTROL_BINARY', ROOT / 'target/release/examples/oram-control'))
CONFIG = {
    'version': 1, 'blocks': 32, 'bucket_capacity': 4, 'block_bytes': 64,
    'operations': 200, 'warmup': 10, 'trials': 2, 'seed': 20261226,
    'workload': 'configured_distribution',
    'address_distribution': {str(i): p for i, p in enumerate([0.4, 0.22, 0.13, 0.09, 0.06, 0.045, 0.03, 0.025])},
    'hot_addresses': [0, 1], 'read_probability': 0.5,
}


@unittest.skipUnless(BINARY.exists(), f'oram-control binary not built: {BINARY}')
class LeakyOperationControlTest(unittest.TestCase):
    def run_mode(self, mode):
        directory = Path(tempfile.mkdtemp(prefix=f'oram-op-{mode}-'))
        config_path = directory / 'config.json'
        config_path.write_text(json.dumps(CONFIG))
        output = directory / 'out'
        subprocess.run([str(BINARY), mode, str(config_path), str(output)], check=True, timeout=600)
        return output

    def test_leaky_reads_emit_one_event_and_writes_emit_two(self):
        output = self.run_mode('leaky_operation')
        private = [json.loads(line) for line in (output / 'private-0.jsonl').read_text().splitlines()]
        observer = [json.loads(line) for line in (output / 'isolated-observer-0.jsonl').read_text().splitlines()]
        events = Counter(row['step'] for row in observer)
        reads = [row for row in private if not row['write']]
        writes = [row for row in private if row['write']]
        self.assertTrue(reads and writes)
        self.assertEqual({events[row['step']] for row in reads}, {1})
        self.assertEqual({events[row['step']] for row in writes}, {2})
        # The example checks every read against its oracle and records the result.
        self.assertTrue(all(row['oracle_verified'] for row in reads))
        self.assertTrue(all(not row['oracle_verified'] for row in writes))

    def test_observer_has_no_operation_field(self):
        output = self.run_mode('leaky_operation')
        for line in (output / 'isolated-observer-0.jsonl').read_text().splitlines():
            self.assertNotIn('write', json.loads(line))

    def test_existing_modes_keep_two_events_per_access(self):
        for mode in ['plaintext', 'encrypt_only']:
            output = self.run_mode(mode)
            observer = [json.loads(line) for line in (output / 'isolated-observer-0.jsonl').read_text().splitlines()]
            events = Counter(row['step'] for row in observer)
            self.assertEqual(set(events.values()), {2}, mode)


if __name__ == '__main__':
    unittest.main()

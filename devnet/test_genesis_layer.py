import hashlib
import io
import tarfile
import tempfile
import unittest
from pathlib import Path

from import_image import SOURCE
from prepare_genesis import genesis_layer
from runner import REVISION, TREE, Refused


class GenesisLayerTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.genesis = Path(scratch.name) / "candidate.json"
        self.data = b'{"ChainIdentifier":69138001}'
        self.genesis.write_bytes(self.data)
        digest = hashlib.sha256(self.data).hexdigest()
        self.qualified = {
            "schema": "ptlc-rc3-native-genesis-candidate-v1",
            "source_revision": REVISION,
            "source_tree": TREE,
            "source_pins": {"source_archive_sha256": SOURCE[1]},
            "test_command": {"actual_exit": 0, "output_complete": True},
            "candidate_genesis_sha256": digest,
            "candidate_genesis_momentum": "2" * 64,
            "candidate_chain_id": 69138001,
        }
        self.prepared = {
            "schema": "ptlc-rc3-private-genesis-preparation-v1",
            "candidate_genesis_bytes": len(self.data),
            "candidate_genesis_sha256": digest,
            "genesis_momentum": "2" * 64,
            "chain_id": 69138001,
        }

    def test_layer_is_reproducible_and_contains_only_the_verified_genesis(self):
        wire = genesis_layer(self.genesis, self.qualified, self.prepared)
        self.assertEqual(wire, genesis_layer(self.genesis, self.qualified, self.prepared))
        with tarfile.open(fileobj=io.BytesIO(wire), mode="r:") as archive:
            entry, = archive.getmembers()
            self.assertEqual(entry.name, "devnet/genesis.json")
            self.assertTrue(entry.isfile())
            self.assertEqual((entry.uid, entry.gid, entry.mode, entry.mtime), (0, 0, 0o600, 0))
            self.assertEqual(archive.extractfile(entry).read(), self.data)

    def test_layer_refuses_a_modified_genesis_or_mismatched_native_record(self):
        with self.assertRaisesRegex(Refused, "preparation and native qualification differ"):
            genesis_layer(self.genesis, self.qualified, {**self.prepared, "chain_id": 1})
        self.genesis.write_bytes(self.data.replace(b"69138001", b"69138002"))
        with self.assertRaisesRegex(Refused, "input digest differs"):
            genesis_layer(self.genesis, self.qualified, self.prepared)


if __name__ == "__main__":
    unittest.main()

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "solutions"))

from oracle import SessionKeyRecoveryOracle, outputs_for_candidate
from seed_search import recover


class SessionKeyRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = json.loads((ROOT / "fixtures" / "oracle-fixtures.json").read_text())

    def oracle(self):
        return SessionKeyRecoveryOracle(
            bytes.fromhex(self.fixture["mac_hex"]),
            self.fixture["base_time_sec"],
            self.fixture["secret_index"],
        )

    def test_fixture_outputs_are_reproduced_independently(self):
        nonce, key = outputs_for_candidate(
            bytes.fromhex(self.fixture["mac_hex"]),
            self.fixture["base_time_sec"],
            self.fixture["secret_index"],
            self.fixture["unknown_bits"],
        )
        self.assertEqual(nonce.hex(), self.fixture["public_nonce_hex"])
        self.assertEqual(key.hex(), self.fixture["session_key_hex"])

    def test_reference_recovers_and_confirms_the_fixture(self):
        oracle = self.oracle()
        answer = recover(oracle)
        self.assertEqual(answer.hex(), self.fixture["session_key_hex"])
        self.assertEqual(oracle.judge(answer), (True, True))

    def test_blind_key_does_not_pass_without_confirmation(self):
        oracle = self.oracle()
        self.assertEqual(oracle.judge(bytes.fromhex(self.fixture["session_key_hex"])), (True, False))
        self.assertEqual(oracle.judge(bytes(32)), (False, False))

    def test_query_budget_and_return_shape_fail_closed(self):
        oracle = self.oracle()
        oracle.confirm(self.fixture["secret_index"])
        with self.assertRaisesRegex(RuntimeError, "Over budget"):
            oracle.confirm(self.fixture["secret_index"])
        with self.assertRaisesRegex(TypeError, "exactly 32 bytes"):
            self.oracle().judge(bytes(31))
        with self.assertRaisesRegex(TypeError, "integer"):
            self.oracle().confirm(1.5)

    def test_public_call_limit_is_enforced(self):
        oracle = self.oracle()
        oracle.info()
        oracle.info()
        with self.assertRaisesRegex(RuntimeError, "at most 2 calls to its public helper oracles"):
            oracle.info()


if __name__ == "__main__":
    unittest.main()


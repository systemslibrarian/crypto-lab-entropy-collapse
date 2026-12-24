"""The kit's runner and rules: the same decisions as the page, and no way around the game."""

import gc
import json
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle  # noqa: E402
from oracle import SessionKeyRecoveryOracle  # noqa: E402
from run_game import GameStopped, Runner  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "oracle-fixtures.json").read_text())
SOLUTION = (ROOT / "solutions" / "seed_search.py").read_text()
STARTER = (ROOT / "starters" / "recover.py").read_text()
KEY = bytes.fromhex(FIXTURE["session_key_hex"])
SECRET = FIXTURE["secret_index"]
PAGE_GAME = ROOT.parent / "src" / "challenge" / "session-key-recovery.ts"


def fixture_game():
    return SessionKeyRecoveryOracle(bytes.fromhex(FIXTURE["mac_hex"]), FIXTURE["base_time_sec"], SECRET)


def body(code):
    """A recover function around `code`."""
    return "def recover(oracle):\n" + textwrap.indent(textwrap.dedent(code).strip("\n"), "    ") + "\n"


def play(source, game=None, time_limit=4.0):
    with Runner(source, time_limit=time_limit) as runner:
        return runner.play(game or fixture_game())


def stopped(test, source, pattern, game=None):
    with test.assertRaisesRegex(GameStopped, pattern):
        play(source, game)


class CommandTests(unittest.TestCase):
    def run_kit(self, program, trials):
        return subprocess.run(
            [sys.executable, "-B", "run_game.py", program, "--trials", str(trials)],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
        )

    def test_solution_wins_every_game_and_starter_none(self):
        result = self.run_kit("solutions/seed_search.py", 5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("5/5 wins", result.stdout)
        result = self.run_kit("starters/recover.py", 3)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0/3 wins", result.stdout)
        self.assertIn(oracle.WRONG_KEY_DETAIL, result.stdout)

    def test_a_broken_rule_stops_the_batch(self):
        with tempfile.TemporaryDirectory() as folder:
            program = Path(folder) / "two_confirms.py"
            program.write_text(body("oracle.confirm(0)\noracle.confirm(1)\nreturn bytes(32)"), encoding="utf-8")
            result = self.run_kit(str(program), 3)
        self.assertEqual(result.returncode, 1)
        self.assertIn("game 1 stopped: Over budget", result.stdout)
        self.assertIn("0 games were completed", result.stdout)


class WinRuleTests(unittest.TestCase):
    def test_solution_wins_the_fixture_game(self):
        outcome = play(SOLUTION)
        self.assertTrue(outcome.won)
        self.assertEqual(outcome.detail, oracle.WIN_DETAIL)

    def test_control_without_the_confirm_call_loses(self):
        control = SOLUTION.replace("oracle.confirm(index)  #", "#")
        self.assertNotEqual(control, SOLUTION)
        outcome = play(control)
        self.assertFalse(outcome.won)
        self.assertEqual(outcome.record["exact_session_key"], True)
        self.assertEqual(outcome.detail, oracle.UNCONFIRMED_DETAIL)

    def test_control_without_the_search_loses(self):
        control = SOLUTION.replace('range(1 << public["unknown_bits"])', "range(1)")
        self.assertNotEqual(control, SOLUTION)
        outcome = play(control)
        self.assertFalse(outcome.won)
        self.assertEqual(outcome.detail, oracle.WRONG_KEY_DETAIL)

    def test_confirming_a_wrong_index_loses_with_the_right_key(self):
        outcome = play(body(f"oracle.confirm({SECRET - 1})\nreturn bytes.fromhex('{KEY.hex()}')"))
        self.assertFalse(outcome.won)
        self.assertEqual(outcome.detail, oracle.UNCONFIRMED_DETAIL)

    def test_right_index_with_a_wrong_key_loses(self):
        wrong = bytearray(KEY)
        wrong[-1] ^= 1
        outcome = play(body(f"oracle.confirm({SECRET})\nreturn bytes.fromhex('{bytes(wrong).hex()}')"))
        self.assertFalse(outcome.won)
        self.assertEqual(outcome.detail, oracle.WRONG_KEY_DETAIL)

    @unittest.skipUnless(PAGE_GAME.exists(), "the page's source is not part of the downloaded kit")
    def test_result_texts_are_the_pages_texts(self):
        source = PAGE_GAME.read_text(encoding="utf-8")
        for name, text in (("won", oracle.WIN_DETAIL), ("unconfirmed", oracle.UNCONFIRMED_DETAIL), ("wrongKey", oracle.WRONG_KEY_DETAIL)):
            match = re.search(rf"\b{name}: '([^']*)'", source)
            self.assertIsNotNone(match, name)
            self.assertEqual(match.group(1), text)


class IsolationTests(unittest.TestCase):
    def test_the_oracle_offers_info_and_confirm_only(self):
        self.assertFalse(play(body("assert sorted(dir(oracle)) == ['confirm', 'info'], dir(oracle)\nreturn bytes(32)")).won)
        for code in (
            "oracle.confirm(oracle._secret_index)\nreturn oracle._session_key",
            "oracle._confirmed_index = 0\nreturn bytes(32)",
            "return oracle.finish(bytes(32))",
            "return oracle.judge(bytes(32))",
        ):
            stopped(self, body(code), "AttributeError")

    def test_the_game_is_not_in_the_programs_process(self):
        search = body(
            """
            import gc, sys
            for value in gc.get_objects():
                if type(value).__name__ == 'SessionKeyRecoveryOracle' or (
                    isinstance(value, dict)
                    and isinstance(value.get('_session_key'), bytes)
                    and isinstance(value.get('_secret_index'), int)
                ):
                    raise RuntimeError('found the game')
            frame = sys._getframe()
            while frame is not None:
                if any(type(v).__name__ == 'SessionKeyRecoveryOracle' for v in frame.f_locals.values()):
                    raise RuntimeError('found the game')
                frame = frame.f_back
            return bytes(32)
            """
        )
        self.assertFalse(play(search).won)
        # The same search finds a game that lives in its own process.
        game = fixture_game()
        namespace = {}
        exec(search, namespace)
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            namespace["recover"](None)
        self.assertTrue(any(value is game for value in gc.get_objects()))


class RefusalTests(unittest.TestCase):
    def test_first_broken_rule_ends_the_game_even_when_caught(self):
        # After the caught error, the program makes the winning call and returns the right key.
        recover_after = f"    oracle.confirm({SECRET})\n    return bytes.fromhex('{KEY.hex()}')\n"
        for code, message in (
            ("try:\n    oracle.confirm(-1)\nexcept Exception:\n    pass", "0 through 4095"),
            ("try:\n    oracle.confirm(4096)\nexcept Exception:\n    pass", "0 through 4095"),
            ("for _ in range(3):\n    try:\n        oracle.info()\n    except Exception:\n        pass", "at most 2 calls to its public helper oracles"),
            ("try:\n    oracle.confirm(True)\nexcept Exception:\n    pass", "must be an integer"),
            ("try:\n    oracle.confirm('5')\nexcept Exception:\n    pass", "must be an integer"),
            ("try:\n    oracle.confirm(1.5)\nexcept Exception:\n    pass", "must be an integer"),
            ("try:\n    oracle.confirm()\nexcept Exception:\n    pass", "must be an integer"),
            ("try:\n    oracle.confirm(2 ** 60)\nexcept Exception:\n    pass", "too large to send"),
            ("try:\n    oracle.confirm(float('nan'))\nexcept Exception:\n    pass", "must be finite"),
        ):
            with self.subTest(code=code):
                stopped(self, body(code) + recover_after, message)

    def test_one_confirm_call_per_game(self):
        stopped(self, body(f"oracle.confirm({SECRET})\ntry:\n    oracle.confirm({SECRET})\nexcept Exception:\n    pass\nreturn bytes.fromhex('{KEY.hex()}')"), "Over budget: this game allows 1 oracle call")
        # As on the page, the call is counted before its index is checked.
        stopped(self, body("oracle.confirm(0)\noracle.confirm(-1)\nreturn bytes(32)"), "Over budget")

    def test_return_values_are_checked_like_the_page(self):
        for code, message in (
            ("return '00' * 32", r"must be a byte array .* but it is string"),
            ("return 7", r"must be a byte array .* but it is number"),
            ("return {'key': bytes(32)}", r"must be a byte array .* but it is object"),
            ("return bytes(31)", r"Wrong length: recover\(oracle\) must be exactly 32 bytes .* you sent 31"),
            ("return bytes(33)", r"you sent 33"),
            ("return [256] * 32", r"byte 0 is not a whole number from 0 to 255"),
            ("return [0.5] * 32", r"byte 0 is not a whole number from 0 to 255"),
            ("return None", r"finished without returning anything"),
            ("raise ValueError('student boom')", r"student boom"),
        ):
            with self.subTest(code=code):
                stopped(self, body(code), message)

    def test_answers_the_page_accepts_are_accepted(self):
        key = KEY.hex()
        for code in (
            f"oracle.confirm({SECRET}.0)\nreturn bytes.fromhex('{key}')",
            f"oracle.confirm({SECRET})\nreturn list(bytes.fromhex('{key}'))",
            f"oracle.confirm({SECRET})\nreturn tuple(bytes.fromhex('{key}'))",
            f"oracle.confirm({SECRET})\nreturn bytearray.fromhex('{key}')",
            f"oracle.confirm({SECRET})\nreturn [float(b) for b in bytes.fromhex('{key}')]",
            f"oracle.info(1)\noracle.info([4095])\noracle.confirm({SECRET})\nreturn bytes.fromhex('{key}')",
            f"oracle.confirm({SECRET})\nreturn xor(bytes.fromhex('{key}'), bytes(32))",
        ):
            with self.subTest(code=code):
                self.assertTrue(play(body(code)).won)
        asynchronous = f"async def recover(oracle):\n    await oracle.info()\n    await oracle.confirm({SECRET})\n    return bytes.fromhex('{key}')\n"
        self.assertTrue(play(asynchronous).won)

    def test_a_process_that_ended_between_two_games_stops_the_batch(self):
        with Runner(body("return bytes(32)")) as runner:
            self.assertFalse(runner.play(fixture_game()).won)
            runner.process.kill()
            runner.process.wait()
            with self.assertRaisesRegex(GameStopped, "ended its Python process"):
                runner.play(fixture_game())

    def test_a_process_that_ended_during_an_oracle_call_stops_the_batch(self):
        with Runner(body("oracle.info()\nreturn bytes(32)")) as runner:
            game = fixture_game()

            def info(argument):
                runner.process.kill()
                runner.process.wait()
                return {}

            game.info = info
            with self.assertRaisesRegex(GameStopped, "ended its Python process"):
                runner.play(game)

    def test_time_limit_stops_the_game(self):
        import run_game
        self.assertEqual(run_game.TIME_LIMIT, 4.0)  # seconds per game, as on the page
        with Runner(body("return bytes(32)")) as runner:
            self.assertEqual(runner.time_limit, 4.0)
        with self.assertRaisesRegex(GameStopped, "longer than 0.5 seconds"):
            play(body("while True:\n    pass"), time_limit=0.5)


class GameTests(unittest.TestCase):
    def test_info_discloses_exactly_the_public_values(self):
        info = fixture_game().info()
        self.assertEqual(sorted(info), ["base_time_sec", "key_bytes", "mac", "public_nonce", "query_budget", "unknown_bits"])
        self.assertEqual(info["mac"].hex(), FIXTURE["mac_hex"])
        self.assertEqual(info["base_time_sec"], FIXTURE["base_time_sec"])
        self.assertEqual(info["unknown_bits"], 12)
        self.assertEqual(info["public_nonce"].hex(), FIXTURE["public_nonce_hex"])
        self.assertEqual(info["key_bytes"], 32)
        self.assertEqual(info["query_budget"], 1)
        self.assertNotIn(SECRET, info.values())
        self.assertNotIn(KEY, info.values())

    def test_every_game_is_fresh(self):
        games = [oracle.create_game() for _ in range(400)]
        indices = [game._secret_index for game in games]
        self.assertTrue(all(0 <= index < 4096 for index in indices))
        self.assertGreater(len(set(indices)), 300)
        self.assertGreater(sum(index >= 2048 for index in indices), 120)
        self.assertGreater(sum(index < 2048 for index in indices), 120)
        macs = [game.info()["mac"] for game in games]
        self.assertTrue(all(len(mac) == 6 and mac[0] & 0x03 == 0x02 for mac in macs))
        self.assertEqual(len(set(macs)), len(macs))
        import time
        now = int(time.time())
        times = [game.info()["base_time_sec"] for game in games]
        self.assertTrue(all(now - 86_400 <= value <= now for value in times))
        self.assertGreater(len(set(times)), 300)


if __name__ == "__main__":
    unittest.main()

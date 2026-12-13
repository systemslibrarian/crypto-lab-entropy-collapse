"""Run a student's recover function against fresh local trials."""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path

from oracle import SessionKeyRecoveryOracle


def load_recover(path: Path):
    spec = importlib.util.spec_from_file_location("student_solution", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    recover = getattr(module, "recover", None)
    if not callable(recover):
        raise TypeError("solution must define recover(oracle) -> bytes")
    return recover


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=6)
    parser.add_argument("--solution", type=Path, default=Path("starters/recover.py"))
    args = parser.parse_args()
    if not 1 <= args.trials <= 20:
        parser.error("--trials must be from 1 through 20")
    recover = load_recover(args.solution)
    successes = 0
    for trial in range(1, args.trials + 1):
        oracle = SessionKeyRecoveryOracle()
        answer = recover(oracle)
        exact, confirmed = oracle.judge(answer)
        won = exact and confirmed
        successes += int(won)
        print(f"trial {trial}: {'recovered' if won else 'rejected'}")
    print(f"successes: {successes}/{args.trials}")
    print("blind candidate-index baseline: 1/4096; blind 32-byte key baseline: 2^-256")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


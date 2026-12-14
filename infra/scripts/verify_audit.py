#!/usr/bin/env python3
"""Verify the bash-mcp audit log's tamper-evidence chain (v1.0.2).

Every entry written since v1.0.2 carries a `chain` field: a hash over the
PREVIOUS entry's chain plus the entry's canonical form. Editing or removing
a chained entry breaks every chain after it.

Usage:
    python3 infra/scripts/verify_audit.py [DIR]

DIR defaults to $XDG_DATA_HOME/bash-mcp (or ~/.local/share/bash-mcp).
Each audit file (audit.jsonl plus its .N / .N.gz backups) is verified
independently: the chain restarts at genesis on every rotation.

Exit codes: 0 = every chained entry verifies; 1 = a mismatch or a
malformed line was found; 2 = no audit files found.

Entries written BEFORE v1.0.2 carry no chain: they are counted as
"unchained" and skipped (the chain seeds at the first chained entry).
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import sys
from pathlib import Path

GENESIS = "0" * 16


def chain_of(prev: str, entry: dict) -> str:
    """Same computation as bash_mcp.audit.chain_of, kept dependency-free."""
    core = {k: v for k, v in entry.items() if k != "chain"}
    canonical = json.dumps(core, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev + canonical).encode("utf-8")).hexdigest()[:16]


def audit_files(data_dir: Path) -> list[Path]:
    """The current log and its backups, current first."""
    files: list[Path] = []
    current = data_dir / "audit.jsonl"
    if current.exists():
        files.append(current)
    for n in range(1, 100):
        found = False
        for suffix in (f".{n}.gz", f".{n}"):
            candidate = data_dir / f"audit.jsonl{suffix}"
            if candidate.exists():
                files.append(candidate)
                found = True
                break
        if not found:
            break
    return files


def verify_file(path: Path) -> tuple[int, int, list[str]]:
    """Verify one file. Returns (chained_ok, unchained, problems)."""
    opener = gzip.open if path.suffix == ".gz" else open
    chained = 0
    unchained = 0
    problems: list[str] = []
    prev = GENESIS
    with opener(path, "rt", encoding="utf-8", errors="replace") as f:
        for number, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as e:
                problems.append(f"{path.name}:{number}: malformed JSON: {e}")
                continue
            if not isinstance(entry, dict) or "chain" not in entry:
                # Pre-v1.0.2 entry: not chained, does not move the chain.
                unchained += 1
                continue
            recorded = entry["chain"]
            if not isinstance(recorded, str) or len(recorded) != 16:
                problems.append(f"{path.name}:{number}: invalid chain field")
                prev = prev  # keep walking with the previous chain
                continue
            if chain_of(prev, entry) != recorded:
                problems.append(
                    f"{path.name}:{number}: CHAIN MISMATCH "
                    f"(expected {chain_of(prev, entry)}, recorded {recorded})"
                )
            else:
                chained += 1
            prev = recorded
    return chained, unchained, problems


def main(argv: list[str]) -> int:
    if len(argv) > 2:
        print(__doc__)
        return 2
    data_dir = Path(argv[1]) if len(argv) == 2 else (
        Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
        / "bash-mcp"
    )
    files = audit_files(data_dir)
    if not files:
        print(f"no audit files under {data_dir}")
        return 2

    total_chained = 0
    total_unchained = 0
    all_problems: list[str] = []
    for path in files:
        chained, unchained, problems = verify_file(path)
        total_chained += chained
        total_unchained += unchained
        all_problems.extend(problems)
        status = "OK" if not problems else "BROKEN"
        print(f"{status:6s} {path.name}: {chained} chained, {unchained} unchained")
    for problem in all_problems:
        print(f"  {problem}")

    if all_problems:
        print(f"FAIL: {len(all_problems)} problem(s) across {len(files)} file(s)")
        return 1
    print(
        f"OK: {total_chained} chained entries verified across {len(files)} file(s)"
        + (f" ({total_unchained} historical entries are unchained)" if total_unchained else "")
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))

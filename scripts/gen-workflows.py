#!/usr/bin/env python3
"""Generate .github/workflows/publish-image.yml from build-image.yml plus workflows-src/publish-*.yml.

  python scripts/gen-workflows.py          write
  python scripts/gen-workflows.py --check  exit 1 when the committed file differs

Why: a nested `uses: ./.github/workflows/build-image.yml` may resolve against the caller's repository when
called cross-repo (unsampled, STANDARD 4 PROVISIONAL), so the build jobs are copied into the signer file.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / ".github/workflows/build-image.yml"
OUT = ROOT / ".github/workflows/publish-image.yml"


def generate() -> str:
    text = SRC.read_text()
    start = text.index("\njobs:\n") + len("\njobs:\n")
    end = text.rindex("\n  result:\n") + 1
    env = text[text.index("\nenv:\n") + 1 : text.index("\njobs:\n") + 1]
    return (ROOT / "workflows-src/publish-head.yml").read_text() + env + "jobs:\n" + text[start:end] + (ROOT / "workflows-src/publish-tail.yml").read_text()


def main() -> int:
    want = generate()
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != want:
            print("::error::publish-image.yml is not the generated output of build-image.yml; run scripts/gen-workflows.py")
            return 1
        return 0
    OUT.write_text(want)
    return 0


if __name__ == "__main__":
    sys.exit(main())

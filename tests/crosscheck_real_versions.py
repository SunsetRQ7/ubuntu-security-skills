#!/usr/bin/env python3
"""Compare the tool's version ordering with dpkg on the versions installed on THIS machine.

Run on a real Debian/Ubuntu box. Takes the installed package versions, pairs them up
(including a few made-up neighbours like '<v>+esm1' and '<v>~1') and checks that
ubuntu_cve_triage.deb_cmp agrees with `dpkg --compare-versions`.
"""
import itertools
import random
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "skills" / "ubuntu-cve-triage" / "scripts"))
import ubuntu_cve_triage as t  # noqa: E402


def dpkg_cmp(a, b):
    def test(op):
        return subprocess.run(["dpkg", "--compare-versions", a, op, b]).returncode == 0
    if test("lt"):
        return -1
    if test("eq"):
        return 0
    return 1


def main(limit=700):
    out = subprocess.run(["dpkg-query", "-W", "-f=${Version}\n"], stdout=subprocess.PIPE,
                         universal_newlines=True).stdout.split()
    versions = sorted(set(out))
    if len(versions) < 10:
        print("too few installed versions to check (%d)" % len(versions))
        return 1
    random.seed(1)
    pairs = [(a, b) for a, b in zip(versions, versions[1:])]
    pairs += [(v, v + "+esm1") for v in versions[:60]]
    pairs += [(v, v + "~1") for v in versions[:60]]
    pairs += random.sample(list(itertools.combinations(versions, 2)), min(300, len(versions)))
    pairs = pairs[:limit]
    bad = []
    for a, b in pairs:
        if t.deb_cmp(a, b) != dpkg_cmp(a, b):
            bad.append((a, b))
    print("compared %d version pairs from %d installed versions: %d mismatches" % (len(pairs), len(versions), len(bad)))
    for a, b in bad[:5]:
        print("  MISMATCH %r vs %r: tool=%d dpkg=%d" % (a, b, t.deb_cmp(a, b), dpkg_cmp(a, b)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

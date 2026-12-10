#!/usr/bin/env bash
# Runs the tests and a few real checks on THIS machine and prints one report.
# Read-only, no root needed. If something looks wrong, paste the report into an issue
# (remove anything private first).
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOOL="$HERE/skills/ubuntu-cve-triage/scripts/ubuntu_cve_triage.py"

command -v python3 >/dev/null 2>&1 || { echo "python3 is missing (sudo apt install python3)"; exit 1; }

echo "### server-check $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "### user: $(id -un) (uid $(id -u))"
# shellcheck disable=SC1091
. /etc/os-release 2>/dev/null; echo "### os: ${PRETTY_NAME:-unknown}"
echo "### kernel: $(uname -r)  arch: $(uname -m)"
echo "### version_signature: $(cat /proc/version_signature 2>/dev/null || echo none)"
echo "### python: $(python3 --version 2>&1)"
echo

echo "## 1. unit tests (offline, includes the dpkg comparison)"
(cd "$HERE" && python3 -m unittest discover -s tests 2>&1 | tail -n 5)
echo

echo "## 2. live tracker shape test (needs internet)"
(cd "$HERE" && UCT_LIVE=1 python3 -m unittest discover -s tests -k Live 2>&1 | tail -n 6)
echo

echo "## 3. version comparison vs dpkg on this machine's real packages"
python3 "$HERE/tests/crosscheck_real_versions.py" 2>&1 | tail -n 6
echo

echo "## 4. what the tool sees on this host"
python3 "$TOOL" --facts 2>&1
echo

echo "## 5. CVE-2026-31431 (Copy Fail)"
python3 "$TOOL" CVE-2026-31431 --debug 2>&1
echo "exit code: $?"
echo

echo "## 6. who owns the Copy Fail module block (checks the tool's owner lookup)"
f=/etc/modprobe.d/disable-algif_aead.conf
if [ -e "$f" ]; then
  dpkg -S "$f" 2>&1
  dpkg -l kmod 2>/dev/null | tail -n 1
  grep -n . "$f"
else
  echo "$f does not exist on this machine"
fi
echo

echo "## 7. CVE-2026-98432 (kernel TCP bug)"
echo "# Canonical's table (blog, 2 Nov 2026): noble fixed in 6.8.0-149.149, jammy 5.15.0-203.213,"
echo "# resolute 7.0.0-43.43, stonking 7.3.0-10.10. Compare with the line below."
python3 "$TOOL" CVE-2026-98432 --debug 2>&1
echo "exit code: $?"
echo

echo "## 8. CVE-2026-53359 (Januscape, KVM nesting)"
python3 "$TOOL" CVE-2026-53359 2>&1
echo "exit code: $?"
echo

echo "## 9. CVE-2024-3094 (xz backdoor); expect NOT_AFFECTED or FIXED on a normal system"
python3 "$TOOL" CVE-2024-3094 2>&1
echo "exit code: $?"

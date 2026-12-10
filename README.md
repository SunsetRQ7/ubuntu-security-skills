# ubuntu-security-skills

Agent skills for Ubuntu security questions that have a definite answer.

Version 0.1 ships one skill, **ubuntu-cve-triage**: give it a CVE, it tells you where this machine stands.

## Why

A kernel privilege-escalation CVE lands and the same questions come up every time. Does my release have the bug?
Is the fixed package installed? Is the fixed kernel the one that's *running*, or am I on the old one until I reboot?
Someone said to block a module as a stopgap: is that still in place, and can it go now?

By hand that's a table on a blog post, `uname -r`, `dpkg`, `grep` over `/etc/modprobe.d`, and hoping you matched
the right row. This does it in one command.

## How it differs from `pro fix`

Ubuntu already ships `pro fix`. `pro fix --dry-run CVE-...` lists the affected packages you have, where the fix lives
(standard updates or ESM) and the apt command, and without `--dry-run` it applies the fix. If that's all you need, use it.
Livepatch is also handled better there than here.

What this adds:

- It runs with no sudo, no Pro account and no prompts.
- It compares the *running* kernel with the fixed version, so "fixed but you haven't rebooted" is its own answer.
- It reports module and sysfs stopgaps (what's in place, which package owns it, when it can go). The `pro fix`
  docs only describe package fixes.
- Exit codes and `--json` for scripts, and a SKILL.md that tells an agent how to read the result and what not to run on its own.

## Run it

```
git clone https://github.com/SunsetRQ7/ubuntu-security-skills
python3 ubuntu-security-skills/skills/ubuntu-cve-triage/scripts/ubuntu_cve_triage.py CVE-2026-31431
```

It's a single Python file with no dependencies, so you can also just download it:

```
curl -fsSLO https://raw.githubusercontent.com/SunsetRQ7/ubuntu-security-skills/main/skills/ubuntu-cve-triage/scripts/ubuntu_cve_triage.py
python3 ubuntu_cve_triage.py CVE-2026-31431
```

No root needed. It does one HTTPS request to ubuntu.com and changes nothing on your machine (the only file it ever writes
is the one you name with `--save-json`).

Copy Fail on an Ubuntu 24.04.5 server where the fix is already running (the module block from Canonical's temporary
mitigation is still in place):

```
CVE-2026-31431   Ubuntu priority: high   CVSS3: 7.8
host: Ubuntu 24.04.5 LTS (noble)   running kernel: 6.8.0-151.151-generic (source linux)

RESULT: FIXED
  [FIXED] linux
      tracker: released (security) | fixed in: 6.8.0-117.117 | here: 6.8.0-151.151 | newest installed: 6.8.0-151.151
      The running kernel has the fix.

Mitigation check (kernel module algif_aead):
  loaded now: no
  load blocked by modprobe config: yes
    /etc/modprobe.d/disable-algif_aead.conf:5  install algif_aead /bin/false  [owned by package kmod]
  The fix is running. Canonical calls the module block temporary and says it isn't needed once the kernel is updated.
  note: Blocking the module can break applications that don't fall back to userspace crypto, and running applications may need a reboot to pick up the fallback (Canonical's warning).
  To lift the block now (Canonical's documented way for kmod's file):
    $ sudo sed -i 's/^/#/' /etc/modprobe.d/disable-algif_aead.conf && sudo reboot
  source: https://ubuntu.com/blog/copy-fail-vulnerability-fixes-available

reboot-required flag: not present
livepatch: not installed
tracker page: https://ubuntu.com/security/CVE-2026-31431
```

| Verdict | Exit code | Meaning |
|---|---|---|
| NOT_AFFECTED | 0 | nothing installed here is affected |
| FIXED | 0 | the fix is installed and running |
| UPDATE_AVAILABLE | 10 | a fix exists but isn't installed |
| REBOOT_REQUIRED | 11 | fixed kernel installed, old one running |
| NO_FIX_YET | 12 | Ubuntu has no fix for this release yet |
| UNKNOWN | 20 | no clear answer; the output says why |

Flags: `--json`, `--debug`, `--module NAME`, `--facts`, `--codename`, `--save-json` and `--offline-json`.

## Mitigation profiles

For CVEs that have a stopgap, `references/profiles.json` tells the tool what to check on the machine.
Two so far, both taken from Canonical's own posts:

- CVE-2026-31431 (Copy Fail): is `algif_aead` loaded or blocked, which package owns the block, and
  once the fix is running, how to lift the block.
- CVE-2026-53359 (Januscape): the KVM `nested` setting for Intel and AMD.

Each profile names its source and the date it was checked. Adding one is a pull request
(see [CONTRIBUTING.md](CONTRIBUTING.md)).

## As an agent skill

Copy `skills/ubuntu-cve-triage/` into your agent's skills folder (for Claude Code that's `~/.claude/skills/`)
and ask something like "am I affected by CVE-2026-31431?". The skill tells the agent to show you
any command and wait for a yes before running it. Read `SKILL.md` and the script before you install
any skill, this one included.

## What it doesn't do

- Apply fixes. It prints them.
- Guess. If Ubuntu hasn't triaged a CVE you get UNKNOWN.
- See the host kernel from inside a container, so kernel CVEs come back UNKNOWN there.
- Get you ESM fixes. It tells you when the fix needs Ubuntu Pro.
- Read Livepatch properly. It only searches the status text for the CVE id.

How each verdict is reached, and what is assumed, is in
[how-it-decides.md](skills/ubuntu-cve-triage/references/how-it-decides.md).

## Status

| Check | Result |
|---|---|
| Unit tests (86, offline) | pass on the author's machine (Ubuntu 24.04, Python 3.12) |
| Version comparison vs `dpkg`, fixed table and real installed versions (700 pairs) | pass on two machines |
| Live tracker response matches what the code reads | yes, Ubuntu 24.04.5 server |
| Copy Fail verdict vs Canonical's table (noble fixed in 6.8.0-117.117) | matches |
| CVE-2026-98432 verdict vs Canonical's table (noble fixed in 6.8.0-149.149) | matches |
| Copy Fail module block is owned by `kmod`, as Canonical says | yes |
| `tools/server-check.sh`, every section, on a real server | pass (v0.1.2, Ubuntu 24.04.5, kernel 6.8.0-151) |
| Ubuntu 22.04, 26.04, cloud and HWE kernels on real machines | not yet |

CI runs the tests on 22.04 and 24.04 runners. There is no 26.04 runner in the matrix.

## Help wanted

The most useful thing you can do is run `bash tools/server-check.sh` on a release or kernel flavour that
isn't in the table above and open an issue with the report. Wrong verdicts are bugs; please include the
CVE id. New mitigation profiles are welcome too.

## Layout

```
skills/ubuntu-cve-triage/   SKILL.md, scripts/, references/
tests/                      unit tests, and a check against real dpkg versions
tools/server-check.sh       runs the tests and real lookups on a machine
```

MIT licensed. [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [MAINTENANCE.md](MAINTENANCE.md), [CHANGELOG.md](CHANGELOG.md).

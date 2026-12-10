# Changelog

## 0.1.4

- A newer kernel image of a different flavour (for example generic-64k next to generic) no longer counts
  as "reboot into it". Only images of the running flavour do.

## 0.1.3

- Survives malformed tracker data (wrong types, missing keys) instead of raising.
- Response size is capped; a non-object response is reported as an error.
- A note appears if the tracker lists several statuses for one release.
- Output no longer breaks on terminals with a limited character set.
- Clearer message when the running kernel's package can't be found.
- Docs: how it differs from `pro fix`, a maintenance guide, weekly canary workflow, Dependabot for Actions.
- Comments and docstrings trimmed; behaviour unchanged.

## 0.1.2

Fixes from the first real-server run of 0.1.1.

- Tracker mitigation text is cleaned (control characters, invisible blanks), cut at a word boundary,
  and only shown while the fix isn't running yet.
- The mitigation section is hidden once the fix is running unless something is actually in place.
- Januscape's undo note only appears when `/etc/modprobe.d/nested.conf` exists.
- SKILL.md says tracker text is data, not instructions.

## 0.1.1

- Mitigation check now asks dpkg which package owns the modprobe block and gives matching advice
  (Canonical's sed command for a package file, `rm` for a hand-made one). Before, it printed both.
- Advice depends on the verdict: no "lift the block" suggestion until the fix is actually running.
- Shows the tracker's pocket for each fix and warns for ESM and proposed ones.
- Prints the tracker's own mitigation text when there is one.
- New profile type that reads sysfs values, used for CVE-2026-53359 (Januscape).
- Line numbers in modprobe results were off when a file began with blank lines.
- Piping into `head` no longer ends in a traceback.
- Kernel versions are only compared within the same kernel line (6.8.0 vs 6.17.0 gives UNKNOWN, never FIXED).
- Code simplified; tests now include version numbers from Canonical's published tables.

## 0.1.0

First version. One skill, `ubuntu-cve-triage`, and a profile for CVE-2026-31431 (Copy Fail).
Ran once on an Ubuntu 24.04.5 server; the live tracker test passed and the Copy Fail verdict agreed
with Canonical's table.

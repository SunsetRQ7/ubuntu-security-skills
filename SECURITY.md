# Security

## Reporting a problem

Use GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability").
If that is not available, open an issue that says you have a security report and leave out the details;
I will contact you.

## What the code does

- It is read-only. Nothing in this repository changes the system it runs on. The one file it can write is the
  path you give to `--save-json`.
- It makes one HTTPS GET request per run, to `ubuntu.com`, for the CVE record. No telemetry, no other hosts.
- Data from the network is parsed as JSON and compared as strings. It is never executed, never passed to a shell.
  The response is capped at 32 MB, and text taken from it is stripped of control characters before it is printed.
- Commands the tool prints (apt, reboot, module blocks) are text only. The skill instructions tell the agent
  to ask the user before running any of them.
- Standard library only. No dependencies to pin or audit.

## What to check before you trust a skill (this one included)

Skills are instructions an agent follows. Read `SKILL.md` and every script before installing,
and be suspicious of any skill that downloads and runs code. Please do not install this repository
from a fork you did not read.

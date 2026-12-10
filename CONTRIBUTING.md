# Contributing

Bug reports with real output are the most useful thing. Run `tools/server-check.sh` on the machine
where it went wrong and paste the report into the issue. Remove anything private first.

Code changes:

- Standard library only, Python 3.8+. Read-only: nothing may write to the system it inspects.
- Add a test for every new decision the tool makes. `python3 -m unittest discover -s tests`
- No exploit or proof-of-concept code, and no step-by-step attack instructions. This repo is for defenders.
- New CVE profiles (`references/profiles.json`) need a link to the vendor's own advisory and the date
  you checked it. Say so in the pull request if you could not test the commands on a real machine.
- Claims in docs need a source or should be marked as unverified.

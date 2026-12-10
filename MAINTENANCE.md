# Maintaining this

Written for whoever keeps the repo alive, which today is one person. Weekly is enough; the tracker doesn't move fast.

## Every week (10 minutes)

1. Open the Actions tab. The weekly canary should be green. If it's red the tracker's JSON probably changed:
   run `python3 skills/ubuntu-cve-triage/scripts/ubuntu_cve_triage.py CVE-2024-3094 --debug` and compare the raw fields
   with the table in `references/how-it-decides.md`.
2. Read Canonical's recent security posts on ubuntu.com/blog. If a new kernel CVE has a stopgap (module block,
   sysctl, sysfs), add a profile (below). If it doesn't, the tool already works on it.
3. Go through new issues. Ask for the report from `bash tools/server-check.sh` if there isn't one.
4. Merge or close pull requests. Dependabot opens one when a GitHub Action has an update.

## When Ubuntu ships a release (April for LTS, October for interim)

- Run `bash tools/server-check.sh` on a fresh VM and read every section.
- Add the release to the Status table in the README only after that run is clean.
- Check whether GitHub offers a runner for it and add it to the CI matrix if so.

## Adding a mitigation profile

1. Find Canonical's post for the CVE. Copy their commands exactly; don't paraphrase a command.
2. Add an entry to `skills/ubuntu-cve-triage/references/profiles.json`: `source`, `checked` (today), and either
   `module` or `sysfs`. `applied_if_exists` lists files that prove the stopgap was applied.
3. Write a test next to the existing profile tests.
4. Try the commands on a throwaway VM if you can. If you couldn't, say so in the pull request and in the profile note.

## Releasing

1. Bump `__version__` in the script and add a section to `CHANGELOG.md`.
2. `python3 -m unittest discover -s tests`, then `bash tools/server-check.sh` on a real machine.
3. Commit, tag `vX.Y.Z`, push the tag, publish a release with the changelog text.

## Keep honest

- The Status table in the README says what was actually run. Don't tick a row you didn't run.
- If the tool can't tell, it says UNKNOWN. Don't change that to look more useful.
- Never add exploit or PoC code.

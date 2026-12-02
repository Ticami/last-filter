# Security Policy

## Supported versions
Security fixes are applied to the latest release (and the default branch).

## Reporting a vulnerability
Please report security issues **privately** through GitHub:
[Report a vulnerability](https://github.com/OWNER/REPO/security/advisories/new) (enable *Private vulnerability reporting*
in the repository settings if the link does not work). Do not open public issues for undisclosed vulnerabilities.

Include the steps to reproduce, the impact, and a suggested fix if you have one. You can expect an acknowledgement within a few days.

## Scope
repo-polish reads the files of the repository you point it at and, only when you run `probe.py`, sends ordinary GET requests to the address you give it (local/private addresses by default). `supply_chain.py --osv` and `readme_check.py --online` contact external hosts only when you pass those flags. It never modifies your repository unless you run `community.py --write` or `manual_review.py --insert`, and never changes GitHub settings on its own.

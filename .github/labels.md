# Label conventions

Use the same labels on issues and pull requests so the project stays easy to triage.
Create them with `python github_meta.py labels --apply` (dry run by default).

**Kind** (pick one): `bug`, `enhancement`, `documentation`, `dependencies`, `question`.

**Area** (add the ones that apply): `area:docs`, `area:testing`, `area:ci`, `area:skills`

**Status and triage**: `good first issue` for small, well-defined starter tasks, `help wanted` when outside
contributions are welcome, `breaking-change` for changes that break users, `duplicate`, `invalid` and `wontfix`
only when closing an issue, always with a reason or link.

Avoid inventing new spellings of an existing kind or area.

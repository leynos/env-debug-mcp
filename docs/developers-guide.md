# Developers' guide

This guide records how the project's development tooling is wired, for people
changing the code or its documentation. User-facing behaviour is in the
[users' guide](users-guide.md), and prose conventions are in the
[documentation style guide](documentation-style-guide.md).

## Markdown formatting

Markdown follows the estate's `markdown-formatting-baseline` rule.

- `make fmt` rewrites Markdown with
  `mdtablefix --in-place --git --include-untracked --wrap --renumber --breaks
  --ellipsis --fences`,
  then runs `markdownlint-cli2 --fix "**/*.md"`.
- `make check-fmt` runs the same `mdtablefix` command with `--check` in place of
  `--in-place`, and fails when any file would change. It does not run the
  linter's fixes.
- `--git --include-untracked` selects the Markdown files Git tracks plus the
  untracked files Git does not ignore, so a new document is checked before it
  is staged.
- `.markdownlint-cli2.jsonc` carries the canonical markdownlint configuration.
  Keep its `config` entries and `ignores` globs; add repository-specific rules
  or globs beside them. `"gitignore": true` makes markdownlint-cli2 skip
  Git-ignored files, which it does not do by default, so `make fmt`'s `--fix`
  cannot rewrite a file mdtablefix left alone.
- CI installs mdtablefix 0.6.1 with the shared `install-mdtablefix` action
  before `make check-fmt`, and the `markdownlint` workflow lints `**/*.md` with
  the pinned `DavidAnson/markdownlint-cli2-action`.

Install mdtablefix 0.6.1 or later locally with
`cargo binstall --no-confirm mdtablefix@0.6.1`, or
`cargo install --locked mdtablefix@0.6.1`. Install markdownlint-cli2 with
`bun add --global markdownlint-cli2` or
`npm install --global markdownlint-cli2`. A missing tool stops `make` with an
error that names it.

`concordat artefact rule run markdown-formatting-baseline` audits this wiring.

`tests/test_markdown_wiring.py` holds the wiring. It runs the real `make fmt`
and `make check-fmt` against recording stubs, so the arguments, the order and
the propagation of a failing tool's exit status are observed. It also parses
the workflows as YAML to require an `install-mdtablefix` step at 0.6.1 or later
before `make check-fmt` and `globs: '**/*.md'` under the lint action's `with:`,
and checks the canonical rule settings in `.markdownlint-cli2.jsonc` and Ruff's
Markdown exclusion and version bound. PyYAML is a development dependency for
that parsing.

It also runs the real `mdtablefix` against a scratch Git repository with an
unformatted Markdown file that is tracked, one that is untracked, and one that
is ignored, to show that `make check-fmt` refuses the first two and not the
third, and that `make fmt` wraps the first two and leaves the third alone.
Those tests are skipped locally when `mdtablefix` is not installed, and fail
when `CI` is set, so CI cannot stop running them. The `make fmt` test also runs
the real `markdownlint-cli2` with the repository's own configuration: an
installed one if there is one, otherwise release 0.20.0 through `npx`. CI
installs none, because the estate baseline rule forbids installing the linter
from a CI shell step, so it takes the `npx` path.

## Python formatting and linting

`make check-fmt` also runs `ruff format --check`, and `make lint` runs
`ruff check`. Ruff is a development dependency bounded to `>=0.17.7,<0.18`,
because `pyproject.toml`'s `lint` tables use rule names that first work in
0.17.7. `required-version` makes an older Ruff on `PATH` stop with an error
instead of skipping the rules it does not know. Markdown is excluded from Ruff
(`extend-exclude`), since mdtablefix owns its formatting.

## Running uv through the helper

Every `uv` call in the Makefile goes through `scripts/uv_gate.py`, a copy of
the helper in
[shared-actions](https://github.com/leynos/shared-actions/tree/main/uv_gate).
It cleans the environment, uses the global uv cache, runs offline first, and
goes online at most once, only when uv proves a cache entry, a managed Python
or a Git source is missing. The copy is vendored byte for byte and is never
edited in place: the concordat `uv-gate-baseline` rule audits its digest, so
the repository's file-length and scripting-stack conventions do not apply to
it, and Ruff excludes it. `make prepare` installs the locked environment, and
every gate that runs the project depends on it. A caller's `UV=/path/to/uv` is
honoured by putting that uv's directory on `PATH`, so the executable must be
named `uv`. A Git-sourced tool that is not cached yet needs uv 0.11.28 or
newer; with an older uv, running the tool once with `uvx` warms the cache.
`uv.lock` changes only through a manual `uv lock`; the gates never change it.

## Docstring coverage

`make lint` first runs `make interrogate`, which needs `uv` and fails on any
Python definition it scans under `env_debug_mcp`, `tests` and `scripts` without
a docstring. It also fails on any `MISSED` row, because interrogate rounds its
percentage to one decimal and so can pass a lone gap in a sufficiently large
codebase. Interrogate 1.7.0 skips a path whose first component below a target
begins with `.tox`, `.venv`, `venv`, `.git` or `.hg`, so
`tests/test_interrogate_gate.py` fails if a tracked Python file sits at such a
name, or in a directory of that name, directly under a target.
`scripts/uv_gate.py` is the vendored shared-actions helper; it is not edited
here, and it ships with complete docstrings. Add a new Python directory to
`INTERROGATE_TARGETS`; the same test asserts the wiring.

## CodeScene coverage publication

Main owns CodeScene (CV-005). Nothing a pull request can start talks to
CodeScene or holds its credential.

- **Pull requests** (`.github/workflows/ci.yml`) run the tests, then measure
  coverage and ratchet it with the shared `generate-coverage` action over
  `./env_debug_mcp`. The report is not uploaded anywhere.
- **Main** (`.github/workflows/coverage-main.yml`) is the one publisher. It
  runs on each push to `main` (and on manual dispatch), in the `codescene`
  environment whose deployment policy admits `main` alone. It generates the
  same coverage, writes the ratchet baseline that pull requests compare
  against, and uploads through the shared `upload-codescene-coverage` action.
  With no `CS_ACCESS_TOKEN` in the environment, the shared action records a
  skipped upload and the run still succeeds, so the publisher works before a
  CodeScene project exists.
- **Known exception.** Merges made with `GITHUB_TOKEN`, such as Dependabot
  automerge, fire no push event, so they reach the publisher only through a
  later push or a manual dispatch. A manual dispatch uploads coverage but does
  not save the ratchet baseline, which the shared action writes only on a push
  to `main`; pull requests keep comparing against the older baseline until a
  later push advances it.

The `generate-coverage` selection in both workflows must match field for field
(`python-source`, format and interpreter), and `.github/cv005.toml` repeats the
`python-source`.

### The CV-005 contract check

`make test-workflow-contracts` runs the shared `cv005-contracts` checker
against this repository's workflows. `make all` includes it, and CI runs it.
The checker is fetched from the `leynos/shared-actions` commit named by
`CV005_CONTRACTS_REF` in the `Makefile`, so the first run needs network access.
Always pin a full 40-character commit: a fix to the contract arrives as a pin
bump, never as a local copy of the rules. The command exits 0 when every clause
holds, 1 with one `clause: message` line per violation, and 2 when the tree or
the configuration cannot be read.

## YAML lint

`make lint` runs `make yamllint` and `make actionlint` as prerequisites.
`make yamllint` runs `yamllint --strict` over every tracked `.yml` and `.yaml`
file, reading `.yamllint.yml`, which extends the estate base
`.yamllint-estate.yml` (a verbatim copy of the concordat canon; do not edit
it). The base ignores Helm chart templates (`**/charts/**/templates/`), so a
tracked file there is passed to yamllint but not checked, and a local `ignore`
in `.yamllint.yml` replaces that entry rather than adding to it. Run it from
the repository root, because yamllint resolves `extends` against the current
directory. `make actionlint` checks the GitHub Actions workflows, accepting the
runner labels in `.github/actionlint.yaml`, and runs ShellCheck over their Bash
and `sh` `run:` scripts when it is on `PATH` (it skips PowerShell steps).

Install the tools locally at the versions CI uses:
`uv tool install yamllint==1.38.0`, and the `actionlint` 1.7.12 and
`shellcheck` 0.11.0 release binaries (a package manager's builds can differ and
change what the lint reports). CI installs the same pinned versions with the
`install-yaml-lint` action of `leynos/shared-actions` before it runs
`make lint`. The `YAMLLINT` and `ACTIONLINT` variables name the commands when
they are not on `PATH`.

## Mutation testing

`.github/workflows/mutation-testing.yml` runs mutmut daily over what changed,
and over everything when started by hand, through the shared `shared-actions`
workflow. It is informational: a surviving mutant points at a test gap and
blocks nothing.

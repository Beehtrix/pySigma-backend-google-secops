# AGENTS.md

This file gives AI agents and other contributors the project facts and rules for working in this repository.

## Project overview

A [pySigma](https://github.com/SigmaHQ/pySigma) backend that converts Sigma detection rules into queries for Google
SecOps (formerly Chronicle). It has two output formats: UDM search queries (`default`) and YARA-L 2.0 rules (`yara_l`).

This repository is the maintained fork of
[AttackIQ/pySigma-backend-secops](https://github.com/AttackIQ/pySigma-backend-secops), whose maintainer's GitHub
account has been deleted. Four names are easy to mix up:

| What | Name |
| --- | --- |
| PyPI package (this fork) | `pysigma-backend-google-secops` |
| PyPI package (AttackIQ's, abandoned) | `pysigma-backend-secops` |
| Python modules (both packages) | `sigma.backends.secops`, `sigma.pipelines.secops` |
| sigma-cli backend and pipeline | `-t secops`, `-p secops_udm` |

Both PyPI packages install the same module files, so installing or uninstalling one changes the other. pySigma's
plugin directory still maps `secops` to AttackIQ's package, so `sigma plugin install secops` installs the old package
over this one. The README's installation section explains both to users. Keep it accurate.

Work lands on this fork's `main` through pull requests. Issues and PRs already filed on the AttackIQ repository
(#3–#12 there) are kept as a record. Don't open new upstream PRs unless AttackIQ becomes active again.

## Supported Python and pySigma versions

- Python 3.11–3.14. Python 3.15 is blocked until `google-re2`, which pySigma requires, ships 3.15 wheels
  ([#8](https://github.com/seanthegeek/pySigma-backend-secops/issues/8)).
- pySigma `>=2.2.0,<3.0.0`. 2.2.0 is what sigma-cli 4.1.0 requires. pySigma 2.0.0 and 2.0.1 depend on `diskcache`,
  which has an unfixed advisory.

## Commands

Poetry 2.5.2 manages the environment and the lock file, and CI pins it to that version. Run it through `uv` with an
explicit Python, because `uvx` otherwise picks the newest installed Python, which may be 3.15:

```bash
uvx --python 3.13 --from 'poetry==2.5.2' poetry install
uvx --python 3.13 --from 'poetry==2.5.2' poetry run python -W error::DeprecationWarning -m pytest
uvx --python 3.13 --from 'poetry==2.5.2' poetry run ruff check .
uvx --python 3.13 --from 'poetry==2.5.2' poetry run ruff format --check .
uvx --python 3.13 --from 'poetry==2.5.2' poetry check --lock
npx -y markdownlint-cli@0.45.0 --disable MD013 -- README.md AGENTS.md CLAUDE.md
```

- **Tests** run from the repository root (pytest's `pythonpath = ["."]` is set in `pyproject.toml`). CI runs them
  with `-W error::DeprecationWarning`, so a new deprecation warning fails the build.
- **Ruff** is pinned to an exact version in the dev dependencies, because its formatting changes between versions.
  Use the pinned one, through Poetry, not a globally installed ruff.
- **Lock file:** the Poetry lock range is `python = ">=3.11.5,<4.0"` (in `[tool.poetry.dependencies]`), narrower
  than the published `requires-python = ">=3.11"`. That lets the dev-only `soupsieve` resolve to a version with
  its security fixes. A contributor environment therefore needs Python 3.11.5 or newer.
- **Updating dependencies for a security fix:** plain `poetry lock` keeps existing pins where they still satisfy the
  constraints. Use `poetry lock --regenerate` to pick up newer versions. Then check the lock with pip-audit:

  ```bash
  python3 -c "import tomllib; print(''.join(f\"{p['name']}=={p['version']}\n\" for p in tomllib.load(open('poetry.lock','rb'))['package']))" > /tmp/lock-reqs.txt
  uvx pip-audit --no-deps --disable-pip -r /tmp/lock-reqs.txt
  ```

## Architecture

- `sigma/backends/secops/secops.py`: `SecOpsBackend`, a pySigma `TextQueryBackend`.
  - It builds the query text: quoting, escaping, regular expressions and negation.
  - `output_format_processing_pipeline` adds the YARA-L pipeline when the `yara_l` format is requested.
  - It does not add the SecOps pipeline by itself (`requires_pipeline = True`). Callers pass
    `secops_udm_pipeline()`, or `-p secops_udm` in sigma-cli.
- `sigma/pipelines/secops/secops.py`: `secops_udm_pipeline()`. In order, it:
  1. sets the event type from the log source or the Windows event ID;
  2. maps Sigma field names to UDM fields;
  3. validates them against the UDM schema;
  4. converts enum values;
  5. strips hash-algorithm prefixes.

  A postprocessing step prepends `metadata.event_type = ...` to each query.
- `sigma/pipelines/secops/yara_l.py`: the YARA-L output pipeline. It prefixes fields with `$event1.`, and
  `YaraLPostprocessingTransformation` (in `postprocessing.py`) wraps the query in the rule template.
- `transformations.py`, `postprocessing.py`, `mappings.py`, `utils.py`, `validators.py`, `errors.py`: the pipeline's
  transformations, field mappings, event-type lookups, UDM field validation and error type.
- `udm_field_schema.json`: the UDM field schema used for validation. `utils/get_field_schema_from_docs.py`
  generates it from Google's documentation.
- `utils/convert_corpus.py`: converts a directory of Sigma rules and writes every result to JSON, for before/after
  comparisons (see below).

## Behaviour worth knowing before changing anything

- **Pipelines change the rule objects they convert.** Parse a rule again for each conversion instead of reusing a
  converted `SigmaRule` or `SigmaCollection`.
- **`convert_rule()` keeps the pipeline from its first call.** Calling it for `default` and then `yara_l` on one
  backend returns a bare query for the second call
  ([#5](https://github.com/seanthegeek/pySigma-backend-secops/issues/5)). `convert()` rebuilds the pipeline for
  each output format.
- **The order of `metadata.event_type` alternatives depends on Python's string hashing**
  ([#3](https://github.com/seanthegeek/pySigma-backend-secops/issues/3)). Set `PYTHONHASHSEED` when comparing
  output between runs.
- **Negation is known to be wrong** for several rule shapes: the backend writes `!=` instead of `NOT`, and loses the
  negation in some cases ([AttackIQ#7](https://github.com/AttackIQ/pySigma-backend-secops/issues/7)). A rewrite is
  planned.
- **YARA-L's section keyword is `condition:`** (singular), per Google's YARA-L 2.0 syntax documentation.

## Verifying a change

- **Every change ships with a test that fails on the old code.** For output formats, compare whole strings, not
  substrings: a template layout bug once passed every substring test.
- **Prove that unrelated output didn't change.** Clone [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) and convert
  its `rules/` directory before and after the change with the same `PYTHONHASHSEED`:

  ```bash
  PYTHONHASHSEED=0 PYTHONPATH=. python utils/convert_corpus.py ../sigma/rules before.json
  PYTHONHASHSEED=0 PYTHONPATH=. python utils/convert_corpus.py ../sigma/rules after.json
  cmp before.json after.json
  ```

  Explain every difference in the PR. Each file records the Python and pySigma versions it was made with. Check that
  they match before comparing.
- **Never `pip install` this plugin into an environment you use for comparisons.** Installing it makes pip resolve
  its dependencies again and can silently change the pySigma version (this once turned a 1.x-versus-2.x comparison
  into 1.x versus 1.x). Load the working tree with `PYTHONPATH=.` instead, and print
  `importlib.metadata.version("pysigma")` before and after a run.
- **Test claims about pip or sigma-cli behaviour in fresh virtual environments, on every supported pySigma version,
  before writing them into the README.** Two versions of the README's plugin warning were wrong because they
  described one pySigma version's behaviour as universal.

## Code conventions

- Ruff for linting and formatting, at the pinned version. Modern type annotations (`X | None`, built-in generics).
- **Errors:** raise pySigma's own error types, for example `sigma.exceptions.SigmaTransformationError`, rather than
  plain `Exception` or `RuntimeError`. sigma-cli catches only `SigmaError` and `NotImplementedError` and turns them
  into a clean message; anything else reaches the user as a traceback. This overrides the general "project errors
  subclass `RuntimeError`" rule. Use `NotImplementedError` for Sigma features the backend cannot express. Raising it
  is better than writing a query that means something different from the rule.
- Don't catch `Exception` broadly. Where a broad catch is deliberate, mark it with `# noqa: BLE001` and a reason
  (see `utils/convert_corpus.py`).
- Markdown passes markdownlint's default rules with MD013 (line length) disabled.
- **Changelog:** a change users would notice (behaviour, output, supported versions, dependencies, documented
  usage) adds an entry to the top section of `CHANGELOG.md` in the same PR, under Added, Changed or Fixed.
  The top section stays marked `(unreleased)` until the release.

## Releases

- Release by version tag `vX.Y.Z`, with a GitHub Release titled `X.Y.Z`. Publishing the release runs
  `.github/workflows/release.yml`. It:
  - checks the tag matches the version in `pyproject.toml`;
  - runs the tests on the locked pySigma and on the latest 2.x;
  - builds the package;
  - publishes to PyPI through trusted publishing (environment `pypi`);
  - attaches the wheel and sdist to the release.
- Before tagging, replace `(unreleased)` in the top `CHANGELOG.md` heading with the release date.
- Every release needs the maintainer's explicit permission.

## Security triage profile

### Trust boundary

- **Attacker-controlled:** Sigma rule files (YAML), including every field value, modifier and condition, when an
  application converts rules it did not write, for example a web service that converts user-uploaded rules.
- **Trusted:** the operator; the installed pySigma, sigma-cli and Python; the bundled `udm_field_schema.json` and
  field mappings; processing-pipeline code shipped in this package.
- **In scope even with trusted input:** generated UDM or YARA-L text that escapes its quoting or regular-expression
  delimiters, so a rule value changes the query's structure (query injection). Also a crash or hang in this
  package's own code while converting a rule.
- **Out of scope:**
  - a query that matches different events than the rule intended, with no quoting escape: report it as a
    correctness bug, like the negation issue;
  - regular-expression denial of service when SecOps runs a query: the regex runs in Google's service, not here;
  - pySigma or sigma-cli vulnerabilities: report those upstream.

### Public entry points

- `SecOpsBackend.convert()` and `SecOpsBackend.convert_rule()`, with `secops_udm_pipeline()` applied
  (`sigma/backends/secops/secops.py`, `sigma/pipelines/secops/secops.py`).
- `sigma convert -t secops -p secops_udm <rule>` in sigma-cli, in both output formats.

### Supported versions

- Only the latest release and `main` receive security fixes. AttackIQ's `pysigma-backend-secops` releases (1.0.0
  and earlier) aren't maintained. See `SECURITY.md`, which also tells reporters to use GitHub's private
  vulnerability reporting.

### Limits and guards worth knowing

- **Regular expressions:** pySigma 2.x checks rule regexes with the RE2 engine by default (`SigmaPolicy`), which
  rejects patterns prone to catastrophic backtracking. This package doesn't run regexes itself.
- **Escaping:** string and regex escaping in the backend's class attributes (`escape_char`, `add_escaped`,
  `re_escape`, `add_escaped_re`) and `convert_value_str` in `sigma/backends/secops/secops.py`.
- **UDM field validation:** `EnsureValidUDMFieldsTransformation` (`transformations.py`) with `is_valid_udm_field`
  (`validators.py`) rejects field names that aren't in the UDM schema.
- **Not escaped:** YARA-L `meta:` values (`postprocessing.py`) are not escaped, so a double quote in a rule title or
  description ends the string early
  ([AttackIQ#12](https://github.com/AttackIQ/pySigma-backend-secops/issues/12)).

### Earlier advisories

- None.

### Validation setup

- **Proof-of-concept directory:** `~/security-pocs/pySigma-backend-secops/`, outside the repository.
- **Confirming the working tree is under test:** run from the repository root with `PYTHONPATH=.`:

  ```bash
  PYTHONPATH=. python -c "import sigma.backends.secops as m; print(m.__file__)"
  ```

  The path must be inside this checkout, not `site-packages`.
- **Advisory fork naming:** GitHub's default name for a temporary private fork of a security advisory.

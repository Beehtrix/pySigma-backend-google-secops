# AGENTS.md

This file gives AI agents and other contributors the project facts and rules for working in this repository.

## Project overview

A [pySigma](https://github.com/SigmaHQ/pySigma) backend that converts Sigma detection rules into queries for Google
SecOps (formerly Chronicle). It has two output formats: UDM search queries (`default`) and YARA-L 2.0 rules (`yara_l`).

This repository is the maintained fork of
[AttackIQ/pySigma-backend-secops](https://github.com/AttackIQ/pySigma-backend-secops), which has had no commits
since 2025-11-28. These names are easy to mix up:

| What | Name |
| --- | --- |
| PyPI package (this fork) | `pysigma-backend-google-secops` |
| PyPI package (AttackIQ's) | `pysigma-backend-secops` |
| Python modules (both packages) | `sigma.backends.secops`, `sigma.pipelines.secops` |
| sigma-cli backend and pipeline | `-t secops`, `-p secops_udm` |

Both PyPI packages install the same module files, so installing or uninstalling one changes the other. pySigma's
plugin directory still maps `secops` to AttackIQ's package, so `sigma plugin install secops` installs the old package
over this one. The README's installation section explains both to users. Keep it accurate.

Work lands on this fork's `main` through pull requests. Issues and PRs already filed on the AttackIQ repository are
kept as a record. Don't open new upstream PRs unless AttackIQ becomes active again.

## Supported Python and pySigma versions

- Python 3.11–3.14. Python 3.15 is blocked until `google-re2`, which pySigma requires, ships 3.15 wheels
  ([#8](https://github.com/seanthegeek/pySigma-backend-secops/issues/8)).
- pySigma `>=2.2.0,<3.0.0`. 2.2.0 is what sigma-cli 4.1.0 requires. pySigma 2.0.0 and 2.0.1 depend on `diskcache`,
  which has an unfixed advisory.

## Commands

Poetry 2.5.2 manages the environment and the lock file, and CI pins it to that version. Run it through `uv` with an
explicit Python, because `uvx` otherwise picks the newest installed Python, which may be 3.15. CI uses 3.14 for
linting and releases:

```bash
uvx --python 3.14 --from 'poetry==2.5.2' poetry install
uvx --python 3.14 --from 'poetry==2.5.2' poetry run python -W error::DeprecationWarning -m pytest
uvx --python 3.14 --from 'poetry==2.5.2' poetry run ruff check .
uvx --python 3.14 --from 'poetry==2.5.2' poetry run ruff format --check .
uvx --python 3.14 --from 'poetry==2.5.2' poetry check --lock
npx -y markdownlint-cli@0.45.0 --disable MD013 -- *.md
```

- **Tests** run from the repository root (pytest's `pythonpath = ["."]` is set in `pyproject.toml`). CI runs them
  with `-W error::DeprecationWarning`, so a new deprecation warning fails the build.
- **Ruff** is pinned to an exact version in the dev dependencies, because its formatting changes between versions.
  Use the pinned one, through Poetry, not a globally installed ruff.
- **Pyright** is also pinned, but CI doesn't run it yet. The code has about 110 known errors, which a planned typing
  change will fix before CI starts enforcing it.
- **Lock file:** the Poetry lock range is `python = ">=3.11.5,<4.0"` (in `[tool.poetry.dependencies]`), narrower
  than the published `requires-python = ">=3.11"`. That lets the dev-only `soupsieve` resolve to a version with
  its security fixes. A contributor environment therefore needs Python 3.11.5 or newer.
- **Updating dependencies for a security fix:** plain `poetry lock` keeps existing pins where they still satisfy the
  constraints. Use `poetry lock --regenerate` to pick up newer versions. Then check the lock with pip-audit:

  ```bash
  d=$(mktemp -d)
  python3 -c "import tomllib; print(''.join(f\"{p['name']}=={p['version']}\n\" for p in tomllib.load(open('poetry.lock','rb'))['package']))" > "$d/lock-reqs.txt"
  uvx pip-audit --no-deps --disable-pip -r "$d/lock-reqs.txt"
  ```

## Architecture

- `sigma/backends/secops/secops.py`: `SecOpsBackend`, a pySigma `TextQueryBackend`.
  - It builds the query text: quoting, escaping, regular expressions and negation.
  - `output_format_processing_pipeline` adds the YARA-L pipeline when the `yara_l` format is requested.
  - It does not add the SecOps pipeline by itself (`requires_pipeline = True`). Callers pass
    `secops_udm_pipeline()`, or `-p secops_udm` in sigma-cli.
- `sigma/pipelines/secops/secops.py`: `secops_udm_pipeline(prepend_metadata=True)`. In order, it:
  1. records the `prepend_metadata` option;
  2. sets the event type from the log source or the Windows event ID;
  3. maps Sigma field names to UDM fields;
  4. checks field names against the UDM schema;
  5. converts enum values;
  6. in values of fields mapped to the UDM `hash` field (`Hashes`, `md5`, `sha1`, `sha256`, `sha512`, `imphash`),
     keeps only the part after the last `|`. This turns `MD5|abc` into `abc`; values written as `ALGO=value`
     are left as they are.

  When `prepend_metadata` is true (the default), a postprocessing step adds `metadata.event_type = ...` in front of
  each query.
- `sigma/pipelines/secops/yara_l.py`: the YARA-L output pipeline. It prefixes fields with `$event1.`, and
  `YaraLPostprocessingTransformation` wraps the query in the rule template.
- `sigma/pipelines/secops/`:
  - `transformations.py`: the pipeline's transformations;
  - `postprocessing.py`: the `metadata.event_type` prefix and the YARA-L rule template;
  - `mappings.py`: field mappings;
  - `utils.py`: event-type lookups;
  - `validators.py`: UDM field-name checks;
  - `errors.py`: the package's error type.
- `udm_field_schema.json`: the UDM field schema. `utils/get_field_schema_from_docs.py` generates it from Google's
  documentation.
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
  ([#3](https://github.com/seanthegeek/pySigma-backend-secops/issues/3)). Set `PYTHONHASHSEED` to a fixed integer
  when comparing output between runs.
- **Negation is known to be wrong** for several rule shapes. The backend deliberately writes `!=` instead of `NOT`
  (see the class docstring), but it loses the negation entirely in some cases
  ([AttackIQ#7](https://github.com/AttackIQ/pySigma-backend-secops/issues/7)). A rewrite is planned.
- **Lists of numbers become unanchored regular expressions:** `DestinationPort: [80, 443]` becomes `/80|443/`, which
  also matches 8080 ([AttackIQ#10](https://github.com/AttackIQ/pySigma-backend-secops/issues/10)).
- **YARA-L's section keyword is `condition:`** (singular), per Google's YARA-L 2.0 syntax documentation.

## Verifying a change

- **Every change ships with a test that fails on the old code.** For output formats, compare whole strings, not
  substrings: a template layout bug once passed every substring test.
- **Prove that unrelated output didn't change.** Clone [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) and convert
  its `rules/` directory before and after the change. Use the Poetry environment, and the same fixed integer
  `PYTHONHASHSEED` for both runs. Don't add `-I` or `-E` to the Python command: they make Python ignore
  `PYTHONHASHSEED`, and the script refuses to run with them.

  ```bash
  poetry() { uvx --python 3.14 --from 'poetry==2.5.2' poetry "$@"; }
  d=$(mktemp -d)                          # a private directory for the script and the results
  (
    set -e                                # stop at the first failing step, without closing the terminal
    git diff --quiet HEAD || { echo "Commit or stash your changes first."; exit 1; }
    cp utils/convert_corpus.py "$d/"      # so the "before" commit can use it too
    git switch main
    poetry install
    PYTHONHASHSEED=0 poetry run python "$d/convert_corpus.py" /path/to/sigma/rules "$d/before.json"
    git switch my-branch
    poetry install
    PYTHONHASHSEED=0 poetry run python "$d/convert_corpus.py" /path/to/sigma/rules "$d/after.json"
    cmp "$d/before.json" "$d/after.json"
  )
  ```

  The block works in bash and zsh. It refuses to start with uncommitted changes, because they would either stop
  `git switch` or be carried onto `main` and change the "before" result. `poetry install` after each switch keeps the
  dependencies in step with the checked-out branch. Explain every
  difference in the PR. Each file records the Python and pySigma versions and where the backend was loaded from.
  When comparing files made in different environments, compare only the results, and check that `jq` succeeded:

  ```bash
  jq -eS .results "$d/before.json" > "$d/before.results" && jq -eS .results "$d/after.json" > "$d/after.results" &&
    cmp "$d/before.results" "$d/after.results"
  ```

- **Keep comparison environments free of installed copies of this package.** The Poetry environment is fine: it
  installs this project in editable mode, which points at the working tree. Don't `pip install` a built wheel, or a
  package from PyPI, into an environment used for comparisons. pip then resolves the dependencies again and can
  silently change the pySigma version; this once turned a 1.x-versus-2.x comparison into 1.x versus 1.x. In a
  separate virtual environment, load the working tree with `PYTHONPATH=.` and check the recorded versions.
- **Test claims about pip or sigma-cli behaviour in fresh virtual environments, on every supported pySigma version,
  before writing them into the README.** Two versions of the README's plugin warning were wrong because they
  described one pySigma version's behaviour as universal.

## Code conventions

- Ruff for linting and formatting, at the pinned version. Modern type annotations (`X | None`, built-in generics).
- **Errors:** raise pySigma's own error types, for example `sigma.exceptions.SigmaTransformationError`, not plain
  `Exception` or `RuntimeError`. sigma-cli catches only `SigmaError` and `NotImplementedError` and turns them into a
  clean message; anything else reaches the user as a traceback. Use `NotImplementedError` for Sigma features the
  backend cannot express. Raising it is better than writing a query that means something different from the rule.
  - The existing `InvalidUDMFieldError` in `errors.py` doesn't follow this rule yet: it subclasses `Exception`, so
    sigma-cli shows a traceback for unknown field names. A planned change will make it a `SigmaTransformationError`.
    Don't copy it as a pattern.
- Don't catch `Exception` broadly. Where a broad catch is deliberate, mark it with `# noqa: BLE001` and a reason
  (see `utils/convert_corpus.py`). Ruff doesn't enforce `BLE` rules today, so the marker documents intent.
- Markdown passes markdownlint's default rules with MD013 (line length) disabled.
- **Changelog:** a change users would notice (behaviour, output, supported versions, dependencies, documented
  usage) adds an entry to the top section of `CHANGELOG.md` in the same PR, under Added, Changed or Fixed.
  The top section stays marked `(unreleased)` until the release.

## Releases

- Release by version tag `vX.Y.Z`, with a GitHub Release titled `X.Y.Z`. Publishing the release runs
  `.github/workflows/release.yml`. It:
  - checks that `poetry.lock` matches `pyproject.toml`, and that the tag matches the version;
  - runs the tests on the locked pySigma and on the latest 2.x;
  - builds the package;
  - publishes to PyPI through trusted publishing (environment `pypi`);
  - attaches the wheel and sdist to the release.
- Before tagging, replace `(unreleased)` in the top `CHANGELOG.md` heading with the release date.
- Every release needs the maintainer's explicit permission.

## Security triage profile

### Trust boundary

- **Attacker-controlled:** Sigma rule files (YAML) when an application converts rules it didn't write, for example
  a service that converts user-uploaded rules or rules pulled from a shared repository. Every part of the rule
  counts: field names, values, modifiers, conditions, detection names and metadata (title, description, author,
  references, tags, false positives).
- **Trusted:** the operator; the installed pySigma, sigma-cli and Python; the bundled `udm_field_schema.json` and
  field mappings; processing-pipeline code shipped in this package.
- **In scope:** a rule that makes the generated UDM query or YARA-L rule escape its quoting, regular-expression
  delimiters or rule structure, so the rule changes the output's structure rather than only its values (query
  injection). This matters because applications use the converter as a boundary: they review or restrict a rule's
  detection logic, then deploy the generated query or YARA-L rule automatically. Also in scope: a hang or unbounded
  memory or CPU use in this package's own code while converting one rule.
- **Out of scope:**
  - a raised exception while converting a rule, including an uncaught non-pySigma exception: report it as a
    regular bug. Rejecting a rule with an error is the intended behaviour;
  - a query that matches different events than the rule intended, with no escape from quoting or structure:
    report it as a regular bug, like the negation issue;
  - slow regular expressions when Google SecOps runs a query: the query runs in Google's service, not here;
  - pySigma or sigma-cli vulnerabilities: report those upstream.

### Public entry points

- `SecOpsBackend.convert()` and `SecOpsBackend.convert_rule()`, with `secops_udm_pipeline()` applied
  (`sigma/backends/secops/secops.py`, `sigma/pipelines/secops/secops.py`).
- `sigma convert -t secops -p secops_udm <rule>` in sigma-cli, in both output formats.

### Supported versions

- No release of this fork has been published yet. Once one is, only the latest release and `main` receive
  security fixes. AttackIQ's `pysigma-backend-secops` releases (1.0.0 and earlier) aren't maintained. See
  `SECURITY.md`, which also tells reporters to use GitHub's private vulnerability reporting.

### Limits and guards worth knowing

- **No size limits or timeouts:** the package has no limits on rule size or conversion time.
- **Regular expressions:** pySigma 2.x compiles every rule regex with the RE2 engine by default (`SigmaPolicy`),
  which rejects syntax RE2 doesn't support, such as lookarounds and backreferences. RE2 doesn't reject patterns that
  would backtrack heavily in other engines; those pass through to the query unchanged. This package never runs a
  regex taken from a rule. Its own regexes have fixed patterns, such as the detection-name check in
  `transformations.py`.
- **Escaping:** string and regex escaping is set by the backend's class attributes (`escape_char`, `add_escaped`,
  `re_escape_char`, `re_escape`, `add_escaped_re`) and done in `convert_value_str` in `sigma/backends/secops/secops.py`.
- **Field names:** `EnsureValidUDMFieldsTransformation` (`transformations.py`) checks field names with
  `is_valid_udm_field` (`validators.py`). Read `is_valid_udm_field` to see exactly how much of a name it checks
  before relying on it.
- **YARA-L rule names and `meta:` values aren't escaped** (`postprocessing.py`): see the known public issues below.

### Earlier advisories

- No security advisories have been published.
- **Known public issues, to be treated as duplicates rather than new reports:**
  - [AttackIQ#11](https://github.com/AttackIQ/pySigma-backend-secops/issues/11): YARA-L rule names keep the title's
    punctuation, including quotes and braces;
  - [AttackIQ#12](https://github.com/AttackIQ/pySigma-backend-secops/issues/12): YARA-L `meta:` values don't escape
    double quotes.

### Validation setup

- **Proof-of-concept directory:** `~/security-pocs/pySigma-backend-secops/`, outside the repository.
- **Confirming the working tree is under test:** inside the proof of concept, print the module's location, and
  run it with `PYTHONPATH` set to the checkout:

  ```python
  import sigma.backends.secops
  print(sigma.backends.secops.__file__)  # must be inside the checkout, not site-packages
  ```

- **Advisory fork naming:** GitHub names temporary private forks `pySigma-backend-secops-ghsa-xxxx-xxxx-xxxx`.

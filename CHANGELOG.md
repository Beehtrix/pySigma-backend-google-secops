# Changelog

All notable changes to this project are documented in this file.

## 2.0.0 (unreleased)

First release of the maintained fork, published as `pysigma-backend-google-secops`. Earlier versions were published
by AttackIQ as `pysigma-backend-secops`.

### Changed

- The package is published as `pysigma-backend-google-secops`. The Python modules (`sigma.backends.secops`,
  `sigma.pipelines.secops`) and the sigma-cli names (`-t secops`, `-p secops_udm`) are unchanged. Both packages
  install the same files, so uninstall `pysigma-backend-secops` before installing this one.
- Requires Python 3.11 to 3.14. Python 3.10 is no longer supported. Python 3.15 isn't supported yet, because
  pySigma's `google-re2` dependency has no build for it
  ([#8](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/8)).
- Requires pySigma 2.2 or newer (below 3.0). pySigma 1.x is no longer supported. Version 1.0.0 capped pySigma below
  2.0, so pip installed the much older 0.1.4 alongside current sigma-cli, which failed with
  `ImportError: cannot import name 'DetectionItemTransformation'`
  ([AttackIQ#8](https://github.com/AttackIQ/pySigma-backend-secops/issues/8)).
- pySigma 2.x checks rule regular expressions with Google's RE2 engine by default, which rejects some Python regex
  features such as lookarounds and backreferences. Rules using them converted with 1.0.0 (on pySigma 1.x) and now
  fail to convert.
- YARA-L `meta:` leaves out fields the rule doesn't set, instead of writing them as `"None"` or `""`
  (AttackIQ#6, by @Anwesh-Mahapatra). `falsepositives = "Unknown"` is no longer added when a rule lists no false
  positives, and `title` is now written before `id`.
- Removed the unused `importlib-resources` dependency.
- README: Quick Start installs sigma-cli and this package together in a new virtual environment, which works whatever
  sigma-cli and other pySigma packages are already installed elsewhere. A new section covers installing into an
  existing environment, including how to undo it ([#11](https://github.com/seanthegeek/pySigma-backend-google-secops/pull/11)).

### Fixed

- YARA-L output used the section keyword `conditions:`; YARA-L 2.0 uses `condition:` (AttackIQ#5, by
  @ryanplasma; fixes AttackIQ#3).
- Loading the UDM field schema no longer raises a `DeprecationWarning` on Python 3.11 and 3.12.
- README: the Python example said the backend applies the SecOps pipeline by itself, which it doesn't; it now
  passes the pipeline explicitly. The installation instructions now explain the upgrade from `pysigma-backend-secops`,
  and warn that `sigma plugin install secops` installs AttackIQ's old package over this one.
- A field name could add structure of its own to the generated query, in both output formats. The UDM field check
  stopped at the first string or enum field it recognised and ignored the rest of the name, and the backend writes
  field names into the query unchanged. So the rule field `'principal.hostname.x = "a" OR principal.hostname'`
  passed the check and produced a query containing `principal.hostname.x = "a" OR principal.hostname = "evil" nocase`.
  Two checks now prevent this:
  - `secops_udm_pipeline()` checks every part of a field name against the UDM schema, so a name that continues after
    a field with no fields of its own, such as `principal.hostname.x`, fails with `InvalidUDMFieldError`;
  - the backend itself rejects any field name that isn't dot-separated parts made of ASCII letters, digits and
    underscores, where no part starts with a digit (optionally after one `$name.` event variable, such as the `$event1.`
    that YARA-L output adds), with `SigmaFeatureNotSupportedByBackendError`. This applies whatever processing pipeline
    is used. Custom pipelines that map fields to names the pattern doesn't allow, such as map syntax
    (`additional.fields["k"]`) or names with hyphens, now fail at the backend instead of producing a query.
- Keywords (values without a field name) were quoted twice in UDM output (`""foo""`), so a keyword could add
  conditions of its own to the query, and in YARA-L output they became a search on a field named `$event1.None`.
  Keywords now raise `NotImplementedError` in both formats, because the backend has no way to search every field for
  a value. This affects 71 SigmaHQ rules, whose output was invalid before
  ([#25](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/25)).

### Added

- `SECURITY.md`, `CHANGELOG.md` and `AGENTS.md`.
- `utils/compare_conversions.py`, for checking that a change doesn't alter the generated queries.

## 1.0.0 (2025-11-28)

Released by AttackIQ as `pysigma-backend-secops`.

- Support for pySigma 1.0. Requires pySigma 1.x and Python 3.10 or newer.

## 0.1.4 (2024-11-06)

- Fixed parenthesis grouping for conditions.

## 0.1.3 (2024-11-04)

- Negated conditions are written with `!=` instead of `NOT`.

## 0.1.2 (2024-11-01)

- Added hash-algorithm and grandparent field mappings.
- Fixed escaping in regular expressions and value lists, escaped forward slashes, and removed leading and trailing
  `.*` from regular expressions.

## 0.1.1 (2024-10-28)

- Fixed the YARA-L output format when used through sigma-cli.

## 0.1.0 (2024-10-25)

- Added the YARA-L 2.0 output format.
- Added `metadata.event_type` mappings, grouped UDM fields, and the `prepend_metadata` pipeline option.

## 0.0.2 (2024-10-17)

- First release on PyPI.

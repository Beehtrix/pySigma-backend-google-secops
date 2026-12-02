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
- YARA-L `meta:` has a new layout ([#22](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/22)).
  1.0.0 wrote `id`, `title`, `description`, `author`, `reference`, `date`, `tags`, `severity` and `falsepositives`,
  with `"None"` or `""` for fields the rule doesn't set, and `falsepositives = "Unknown"` when a rule listed none.
  Now:
  - the keys, in this order, are `rule_name`, `id`, `description`, `author`, `reference`, `date`, `tags`, `severity`,
    `tactic`, `technique` and `false_positives`. `title` is now `rule_name`, `falsepositives` is now
    `false_positives`, and `rule_name` is written first, before `id`;
  - a key is left out when the rule doesn't set it (AttackIQ#6, by @Anwesh-Mahapatra);
  - `severity` is capitalized: `High` instead of `high`;
  - `tactic` lists the MITRE ATT&CK tactic IDs of the rule's `attack.` tags, in tag order and without repeats
    (`attack.execution` gives `TA0002`, so `attack.persistence` and `attack.execution` give `TA0003, TA0002`);
  - `technique` lists the technique and sub-technique IDs of the `attack.` tags in upper case (`attack.t1059.001`
    gives `T1059.001`);
  - `tags` still lists every tag as written. Other ATT&CK IDs (groups, software, data sources, mitigations,
    assets), unknown `attack.` names and tags from other namespaces appear only there.

  The tactic names are the 12 in the Sigma tags appendix, plus `reconnaissance` (TA0043), `resource-development`
  (TA0042), `stealth` (TA0005, MITRE's current name for what the appendix calls `defense-evasion`) and
  `defense-impairment` (TA0112), which SigmaHQ's rules use. A tag's name is lower-cased, and `_` is read as `-`,
  before it is looked up; the `attack` namespace may be in any case.
- Removed the unused `importlib-resources` dependency.
- README: Quick Start installs sigma-cli and this package together in a new virtual environment, which works whatever
  sigma-cli and other pySigma packages are already installed elsewhere. A new section covers installing into an
  existing environment, including how to undo it ([#11](https://github.com/seanthegeek/pySigma-backend-google-secops/pull/11)).

### Fixed

- `|re` values no longer have every backslash doubled, so `\d+` is written as `/\d+/` instead of `/\\d+/`
  ([#27](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/27)). Each backslash pair is kept as
  written, and a backslash is added only before a `/` or `"` that isn't already escaped. A pattern with `\Q...\E`
  is rejected, because the text between them isn't escaped the same way. On SigmaHQ's `rules/` directory 108 of
  6,328 conversions change, all inside `/regex/` literals.
- The `default` output format wrote `() AND (query)`, which isn't valid UDM search, for a rule with no event type, such
  as one with an unmapped log source. 1.0.0 did the same. Now the query is written without a prefix, the same as
  with `prepend_metadata=False`
  ([#4](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/4)).
- YARA-L `events:` wrote the event-type condition and the rule's query on separate lines without parentheses. When
  the query had a top-level `OR`, Google's documentation doesn't say whether that means
  `type AND (a OR b)` or `(type AND a) OR b`, which would match every event type for `b`. Google says only that
  predicates on separate lines are joined with `and` and that an explicit `or` groups the predicates around it
  ([expressions](https://docs.cloud.google.com/chronicle/docs/yara-l/expressions), "Logical expressions"). Each
  line is now written in parentheses, so the output means `(type) AND (query)`. For example, the rule
  `a or b` gives `($event1.metadata.event_type = "PROCESS_LAUNCH")` followed by
  `($event1.target.process.file.full_path = "x.exe" nocase OR $event1.target.process.command_line = "y" nocase)`.
  1.0.0 wrote the same unparenthesised lines. All 1,889 YARA-L rules converted from SigmaHQ's rules change, only
  by the added parentheses; 199 of them have a top-level `OR` in the query. The default format is unchanged.
  Google's documentation shows parenthesised groups in `events:` (the same page, "Logical expressions" and "Data
  table lookups in logical expressions", and the "Suspicious process launch" example on the
  [examples page](https://docs.cloud.google.com/chronicle/docs/yara-l/yara-l-2-0-examples)), but not a line that is
  a single comparison in parentheses, or `nocase` inside parentheses. Those two haven't been confirmed on a SecOps
  tenant ([#40](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/40)).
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
- Values could close their quotes or their `/.../` regular expression and add conditions of their own to the
  generated query, in both output formats. Every regular expression is now written by one helper,
  `_regex_literal` in `sigma/backends/secops/secops.py`, which adds the `/` delimiters. AGENTS.md's "Escaping" bullet
  lists the code that escapes each kind of value. Fixed:
  - in a list of values, `/` is now escaped as `\/`, so `['a/ OR principal.user.userid = /root', 'c']` stays inside
    one regular expression. Five SigmaHQ rules with paths in value lists, such as the sudoers rule that was written
    `= //etc/sudoers|...`, are affected
    ([#24](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/24));
  - a value with a wildcard in the middle, such as `a*b` or `a?b`, was written as an undelimited pattern
    (`= a.*b nocase`). It is now a regular expression anchored the way the value is: `/^a.*b$/`, and `/a.*b/` for
    `*a*b*` ([#17](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/17));
  - `|cased` values with `contains`, `startswith` or `endswith` were quoted, then put inside a regular expression
    without escaping `/` (`/"abc"/`). They are now converted like other values, without `nocase`, so the literal
    quotes reported in [#29](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/29) are gone too.
    A `|cased` value without wildcards now converts to a quoted string without `nocase` instead of raising
    `NotImplementedError`, and `not` is kept for all `|cased` values instead of being dropped (the `|cased` part of
    [#30](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/30))
    ([#35](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/35));
  - several values were written as the empty regular expression `//`, which starts a comment in UDM search and
    YARA-L: a value of two or more `*` wildcards, an empty `|re` pattern, and an empty string or a value of only `*`
    wildcards in a negated list. Now a value of only `*` wildcards is written as `/^/`, as a single `*` already was;
    an empty `|re` pattern raises `SigmaFeatureNotSupportedByBackendError` (with a flag, `|re|i: ''` is written as
    `/(?i)/` and still converts); and an empty string in a negated list is
    written as `/^$/`. Five SigmaHQ rules with an empty string in a negated list are affected
    ([#36](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/36));
  - a value containing a line break was written unchanged, so rule text could start a new line of the query. A value
    containing any character Python's `str.splitlines()` treats as a line boundary now raises
    `SigmaFeatureNotSupportedByBackendError`: line feed, carriage return, U+000B (line tabulation), U+000C (form
    feed), U+001C to U+001E (file, group and record separators), U+0085 (next line), U+2028 (line separator) and
    U+2029 (paragraph separator) ([#36](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/36));
  - a value with a literal `*` or `?` (escaped in the rule) and no wildcards was written without quotes. It is now a
    quoted string, with only backslashes and double quotes escaped. One SigmaHQ rule is affected;
  - a `|cidr` value with an IPv6 scope ID (the part after `%`, such as `fe80::%eth0/64`) was written inside the
    quotes of `net.ip_in_range_cidr(field, "...")` unchanged, so `fe80::%x") OR principal.hostname = ("y/64` added
    a condition and a scope ID could hold a line break. Python's `ipaddress` module accepts almost any text in a
    scope ID. CIDR values with a scope ID now raise `SigmaFeatureNotSupportedByBackendError`; other CIDR values
    convert as before ([#38](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/38)).
- YARA-L `meta:` values were written between double quotes without escaping, so a `"` in a title, description,
  author, reference, tag or false positive ended the string early, and the rest of the text became part of the
  rule. For example, `description: Detects "svchost" renamed` gave `description = "Detects "svchost" renamed"`.
  Every `meta:` value is now written by one helper, which puts a backslash before each `\` and `"`
  (`"Detects \"svchost\" renamed"`, and `C:\Users` becomes `C:\\Users`). This also covers `id` and `level`,
  which pySigma doesn't check when a rule is parsed with `collect_errors=True`. A value containing a line break (any
  character in the list above) now raises `SigmaFeatureNotSupportedByBackendError`, whose message names the meta
  key (`Meta value for 'id' ...`). pySigma removes line breaks from
  the other fields when it reads a rule file, but not from `id` or `level` (an `id` of `abc" x` followed by a line
  break started a new line of the rule) or from a field set on a rule object after parsing.
  The `meta:` block of 594 of the 1,889 YARA-L rules converted from SigmaHQ's rules changes, mostly in
  `description`. Google documents these escapes for quoted strings in searches and YARA-L expressions, but not for
  the `meta:` section, so they haven't been confirmed there on a SecOps tenant
  ([#44](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/44)).
- YARA-L rule names were the title lower-cased with spaces replaced by `_`, so they kept the title's other
  punctuation, such as `(`, `/`, `-`, `"` and `{`: `Rename (svchost) via cmd/powershell - test` gave
  `rule rename_(svchost)_via_cmd/powershell_-_test`. The name is now built from lower-case ASCII letters, digits and
  `_` only: each run of other characters becomes one `_`, and `_` is removed from both ends, giving
  `rename_svchost_via_cmd_powershell_test`. Letters outside ASCII are dropped too (`Café au lait` gives
  `caf_au_lait`). The name gets a `sigma_` prefix when it would otherwise be empty, start with a digit, or be a
  single word, which could be a YARA-L keyword: the title `Test` now gives `sigma_test`, not `test`. 821 of the
  1,889 YARA-L rules converted from SigmaHQ's rules get a different name. More titles now give the same
  name: `a/b`, `a b` and `A-B` all give `a_b`. No two SigmaHQ rules share a name. Google doesn't document which
  characters a rule name may contain or how long it may be, or what happens to rules with the same name, so this
  hasn't been confirmed on a SecOps tenant
  ([#43](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/43)).
- In YARA-L output, a number in a rule's `references` or `falsepositives` list raised `TypeError`; it is now written
  as text. When one of these fields isn't a list at all (pySigma keeps such a value when a rule is parsed with
  `collect_errors=True`), a number raised `TypeError` and a string was split into its characters
  (`references: 'abc'` gave `reference = "a, b, c"`). Such a value now raises `SigmaTransformationError`
  (`Rule field 'references' must be a list, not str`), and so does a `tags` value that isn't a list, which can only
  be assigned to a parsed rule (pySigma drops one when it reads a rule). `None` in any of the three still leaves the
  line out, and a tuple is accepted; anything else, a set included, is rejected. A title that isn't a string
  raised `AttributeError`; it now raises `SigmaTransformationError`. (sigma-cli doesn't reach either case: it stops
  at pySigma's own checks of these fields.)
- A rule's own top-level `event_types` value was written into the query unescaped, so it could close the quotes and
  add conditions of its own (query injection), in both output formats
  ([#26](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/26)). For example,
  `event_types: 'X") OR (principal.hostname = "y'` produced a query that started with
  `(metadata.event_type = "X") OR (principal.hostname = "y")`. Each value must now be one of the 103 names in the
  UDM `metadata.event_type` list. Anything else raises `SigmaTransformationError`: an unknown name, a number, a
  mapping, and also an empty list, an empty string, `0` and `false`. The rule's own value is
  kept on the rule object, where rule files can't set it, so the check holds on every conversion of a parsed rule.
  Only a missing `event_types` key, or one set to `null`, means the rule sets none. The names are also checked against
  `[A-Z0-9_]+` just before they are written.
  Event types the pipeline works out from the log source or the Windows event ID are not checked against the list
  yet, because the event-ID table itself uses six names that the list lacks
  ([#31](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/31)). The internal class
  `SetRuleEventTypeFromLogsourceTransformation` (not exported by the package) now needs the UDM schema as its
  `udm_schema` argument.
- A list as a rule's `event_types` value raised `TypeError` in 1.0.0; it now works
  ([#21](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/21)).
- The `metadata.event_type` alternatives are written in sorted order. In 1.0.0 their order changed from one Python
  process to the next, so the same rule could convert to differently ordered text
  ([#3](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/3)). When a rule has several event types
  and the same field is mapped differently for them (for example `Image` for a file event and for a process event),
  the mapping of the alphabetically first event type now always wins. In 1.0.0 the winner depended on the same
  process-to-process ordering.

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

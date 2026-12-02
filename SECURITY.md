# Security Policy

## Reporting a vulnerability

Please don't open a public GitHub issue for an undisclosed security vulnerability. Report it privately through
GitHub's private vulnerability reporting instead: open the **Security** tab of
[this repository](https://github.com/seanthegeek/pySigma-backend-google-secops) and choose **Report a vulnerability**.

Please include:

- the affected version of `pysigma-backend-google-secops`, or the commit;
- the versions of pySigma, sigma-cli (if used) and Python;
- the Sigma rule, or the smallest rule that shows the problem, and the output format (`default` or `yara_l`);
- what happens, what you expected, and the potential impact;
- any suggested fix or workaround.

## What counts as a vulnerability

This package converts Sigma rules into Google SecOps UDM search queries and YARA-L 2.0 rules. Treat rule files as
untrusted input when an application converts rules it didn't write. Examples of vulnerabilities:

- any part of a rule (a field name, value, title or other metadata) that escapes the generated query's quoting,
  regular-expression delimiters or YARA-L rule structure, so it changes the output's structure rather than only its
  values (query injection);
- a hang, or unbounded memory or CPU use, in this package's own code while converting one rule.

These are not treated as vulnerabilities:

- an error raised while converting a rule, even an unexpected one. Please report it as a regular bug;
- a generated query that matches different events than the rule intended, without any escape from quoting or
  structure. Please report that as a regular bug;
- slow regular expressions when Google SecOps runs a query. The query runs in Google's service, not in this package;
- vulnerabilities in pySigma or sigma-cli themselves. Please report those privately to the
  [pySigma](https://github.com/SigmaHQ/pySigma) or [sigma-cli](https://github.com/SigmaHQ/sigma-cli) project, not
  in a public issue.

Some security issues are already known and tracked in public, so there's no need to report them again while
they're unfixed:

- every issue in this repository labelled
  [`security`](https://github.com/seanthegeek/pySigma-backend-google-secops/issues?q=label%3Asecurity) that is
  still open or was closed without a fix;
- field names that add query structure, being fixed in pull request
  [#13](https://github.com/seanthegeek/pySigma-backend-google-secops/pull/13);
- YARA-L rule names keep the title's punctuation, including quotes and braces
  ([AttackIQ#11](https://github.com/AttackIQ/pySigma-backend-secops/issues/11));
- YARA-L `meta:` values don't escape double quotes
  ([AttackIQ#12](https://github.com/AttackIQ/pySigma-backend-secops/issues/12)).

A new way to trigger one of these, or one that comes back after a fix, is new information, so please report it
privately.

## Supported versions

No release of this fork has been published yet. Once one is, security fixes go into the latest release and the
`main` branch. Older releases don't receive backported fixes.

Releases of `pysigma-backend-secops` published by AttackIQ (versions 1.0.0 and earlier) aren't maintained. Please
switch to `pysigma-backend-google-secops`.

## Disclosure process

After a report arrives, the maintainer confirms the issue, assesses its impact, and prepares a fix in a private
fork. The fix and a security advisory are published together.

Until the first release of this fork is published, no released version is affected, so once the maintainer agrees,
a confirmed vulnerability is normally fixed in a public issue and pull request instead.

Please don't publish details or a proof of concept until a fix or mitigation is released, or until the maintainer
agrees.

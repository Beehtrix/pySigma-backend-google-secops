# pySigma Google SecOps (Chronicle) Backend (Beta)

![Tests](https://github.com/seanthegeek/pySigma-backend-google-secops/actions/workflows/test.yml/badge.svg)
![Status](https://img.shields.io/badge/Status-pre--release-orange)
![PyPI version](https://badge.fury.io/py/pysigma-backend-google-secops.svg)
![Python versions](https://img.shields.io/pypi/pyversions/pysigma-backend-google-secops.svg)
![pySigma version](https://img.shields.io/badge/pySigma-2.2%2B-blue)
![License](https://img.shields.io/github/license/seanthegeek/pySigma-backend-google-secops.svg)

## Contents

- [pySigma Google SecOps (Chronicle) Backend (Beta)](#pysigma-google-secops-chronicle-backend-beta)
  - [📖 Overview](#-overview)
  - [🚀 Quick Start](#-quick-start)
  - [🛠️ Advanced Features](#️-advanced-features)
  - [Development Status](#development-status)
  - [🚀 Latest Features](#-latest-features)
  - [🔧 Processing Pipelines](#-processing-pipelines)
  - [📤 Output Formats](#-output-formats)
  - [🗺️ Field Mappings](#️-field-mappings)
  - [🤝 Contributing](#-contributing)
  - [📄 License](#-license)

## 📖 Overview

The **pySigma SecOps Backend** transforms Sigma Rules into UDM queries and YARA-L 2.0 for Google SecOps, formerly Chronicle.

This is the maintained fork of AttackIQ's
[pySigma-backend-secops](https://github.com/AttackIQ/pySigma-backend-secops).
It is published on PyPI as `pysigma-backend-google-secops`. The Python modules (`sigma.backends.secops` and
`sigma.pipelines.secops`) and the sigma-cli target name (`secops`) are unchanged.

### 🔑 Key Features

- **Backend**: `sigma.backends.secops` with `SecOpsBackend` class
- **Pipelines**: Provides `secops_udm_pipeline` for query tables and field renames
- **Output**: Query strings in Google SecOps UDM (Unified Data Model) format and YARA-L 2.0 Detection Rules format

**This backend is currently in development and not yet complete.**

### 🧑‍💻 Maintainer

This fork is maintained by [Sean Whalen](https://github.com/seanthegeek).

It was originally developed by Stephen Lincoln at AttackIQ. See the
[original project](https://github.com/AttackIQ/pySigma-backend-secops).

## 🚀 Quick Start

1. Install sigma-cli and the package in a new virtual environment. The package needs Python 3.11 to 3.14 and
   pySigma 2.2 or newer, so first check that `python3 --version` (on Windows, `py --version`) shows 3.11 to 3.14. If
   it doesn't, use a supported interpreter in the first command below, for example `python3.12` (on Windows,
   `py -3.12`).

   ```bash
   python3 -m venv secops-env
   source secops-env/bin/activate      # fish: activate.fish; csh: activate.csh
   pip install --upgrade sigma-cli pysigma-backend-google-secops
   ```

   On Windows, create the environment with `py -m venv secops-env` and activate it with `secops-env\Scripts\activate`.
   PowerShell may first need `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser` to allow the
   activation script to run. Activate the environment again in each new terminal before running `sigma` or your own
   Python scripts.

   To use the backend only from Python, `pip install pysigma-backend-google-secops` in the new environment is enough.

   A new environment matters because all pySigma packages in one environment, such as backends and pipelines, share
   a single pySigma, and some still need an older one. To install into an existing environment instead, read
   [Installing into an existing environment](#installing-into-an-existing-environment) first.

   > **Warning:** Don't manage this backend with sigma-cli's plugin commands. pySigma's plugin directory still points
   > `secops` at the old AttackIQ package, so `sigma plugin install secops` replaces this package with an old release
   > of that one. With pySigma 2.x, sigma-cli then fails with an `ImportError` on every command, including
   > `sigma plugin uninstall`. `sigma plugin upgrade` doesn't update this package either. Install and upgrade it with pip.
   > If `sigma plugin install secops` has already been run, restore this package with:
   >
   > ```bash
   > pip uninstall pysigma-backend-secops
   > pip install --force-reinstall --no-deps pysigma-backend-google-secops
   > ```

   **Note:** pySigma checks regular expressions with Google's RE2 engine by default, which rejects some Python regex features such as lookaheads (`(?=...)`). Python 3.15 is not supported yet because pySigma's `google-re2` dependency has no build for it (see [issue #8](https://github.com/seanthegeek/pySigma-backend-google-secops/issues/8)).

2. Convert a Sigma rule to Google SecOps UDM query using sigma-cli:

   ```bash
   sigma convert -t secops -p secops_udm path/to/your/rule.yml
   ```

3. Or use in a Python script:

   ```python
   from sigma.rule import SigmaRule

   from sigma.backends.secops import SecOpsBackend
   from sigma.pipelines.secops import secops_udm_pipeline

   # Load your Sigma rule
   rule = SigmaRule.from_yaml(
       """
      title: Mimikatz CommandLine
      status: test
      logsource:
            category: process_creation
            product: windows
      detection:
            sel:
               CommandLine|contains: mimikatz.exe
            condition: sel
      """
   )

   # Convert the rule
   udm_pipeline = secops_udm_pipeline()
   backend = SecOpsBackend(processing_pipeline=udm_pipeline)
   print(backend.convert_rule(rule)[0])
   ```

   Output:

   ```text
   (metadata.event_type = "PROCESS_LAUNCH") AND (target.process.command_line = /mimikatz\.exe/ nocase)
   ```

### Installing into an existing environment

The install command upgrades the environment's sigma-cli and pySigma, or adds them, which can break other pySigma
packages installed there, such as backends and pipelines. First save the list of installed packages, so you can
undo the install:

```bash
pip freeze > before.txt
```

If the environment has AttackIQ's `pysigma-backend-secops`, uninstall it next. The two packages contain the same
files, so uninstalling the old one after installing this one deletes this package's files too. This package's
backend is still selected with `-t secops` in sigma-cli.

```bash
pip uninstall pysigma-backend-secops
```

Then install, and check the result:

```bash
pip install --upgrade sigma-cli pysigma-backend-google-secops
pip check
```

pip may print a dependency-conflict error during the install; the install still completes. If `pip check` lists
another pySigma package, such as a backend or pipeline, the installed version of that package doesn't work with the
pySigma this package needs. Undo the install, and use a new environment for this package instead, as in
[Quick Start](#-quick-start).

To undo, uninstall this package (and sigma-cli, if `before.txt` doesn't list it), then reinstall the saved versions.
This also brings back AttackIQ's package if you had it. Dependencies the install added stay installed, which is
harmless.

```bash
pip uninstall pysigma-backend-google-secops
pip install -r before.txt
```

If you installed without saving `before.txt`, set up a new environment for your other pySigma packages instead of
repairing this one. Install them there together with sigma-cli, if you use it, so pip picks versions that work with
them, and use that environment for them from now on. For example:

```bash
python3 -m venv other-env
source other-env/bin/activate      # fish: activate.fish; csh: activate.csh
pip install sigma-cli pysigma-backend-elasticsearch
```

On Windows, create and activate the environment as described in [Quick Start](#-quick-start).

If you uninstalled AttackIQ's package after installing this one, restore this package's files with:

```bash
pip install --force-reinstall --no-deps pysigma-backend-google-secops
```

### 🖥️ sigma-cli

Use with `sigma-cli` per [typical sigma-cli usage](https://github.com/SigmaHQ/sigma-cli#usage):

```bash
sigma convert -t secops -p secops_udm -f default -s ~/sigma/rules
```

### 🐍 Python Script

Use the backend in a standalone Python script. The backend doesn't apply the SecOps pipeline by itself, so pass
`secops_udm_pipeline()` when you create it.

```python
from sigma.collection import SigmaCollection
from sigma.backends.secops import SecOpsBackend
from sigma.pipelines.secops import secops_udm_pipeline

# An example rule as a YAML string
rule_yaml = """
title: Mimikatz CommandLine
status: test
logsource:
    category: process_creation
    product: windows
detection:
    sel:
        CommandLine|contains: mimikatz.exe
    condition: sel
"""

# The backend needs the SecOps UDM pipeline, which maps Sigma fields to UDM fields
secops_backend = SecOpsBackend(processing_pipeline=secops_udm_pipeline())

# Convert the rule to a UDM search query
print("UDM query:")
print(secops_backend.convert(SigmaCollection.from_yaml(rule_yaml))[0])

# Convert it to a YARA-L 2.0 rule. The pipeline changes the rule it converts,
# so parse the YAML again for each conversion instead of reusing the parsed rule.
print("\nYARA-L 2.0 rule:")
print(secops_backend.convert(SigmaCollection.from_yaml(rule_yaml), output_format="yara_l")[0])
```

Output:

```text
UDM query:
(metadata.event_type = "PROCESS_LAUNCH") AND (target.process.command_line = /mimikatz\.exe/ nocase)

YARA-L 2.0 rule:

rule mimikatz_commandline {
  meta:
    rule_name = "Mimikatz CommandLine"

  events:
    ($event1.metadata.event_type = "PROCESS_LAUNCH")
    ($event1.target.process.command_line = /mimikatz\.exe/ nocase)

  condition:
    $event1
}
```

## 🛠️ Advanced Features

### 🔄 Pipeline Args

- `prepend_metadata`: Prepends `(metadata.event_type = <event_type>) AND` to the query
  - Defaults to `True`
  - When `True` will prepend `(metadata.event_type = <event_type>) AND` to the query
  - When `True` and no event type applies to a rule (for example, its log source isn't mapped), no prefix is written
    and the query is the same as with `False`
  - When False, the `metadata.event_type` field/values will be excluded from the query

### Event Type and Field Mapping Determination

- `resolve_event_source` in `sigma/pipelines/secops/event_types.py` chooses each rule's event types and field
  mappings. The types follow Google's
  [WINDOWS_SYSMON parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon) for
  Sysmon log sources and its
  [WINEVTLOG parser](https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog) for the
  Windows Security log.
- The log source's category, service and product are each looked up in a table of their own.
- For `product: windows` with `service: sysmon` or `service: security`, the types come from the event IDs that the
  rule's condition requires. If any of them has no documented type, no `metadata.event_type` filter is written.
- A rule's own top-level `event_types` value replaces the types from the log source.
- Field mappings are determined by the rule's log source, or by its own `event_types`.
- Common field mappings are applied automatically after event type mappings

## Development Status

This backend is currently under development. The following features are planned or in progress:

- [x] Customize backend to use regex for contains, startswith, endswith, etc.
- [x] Implement `nocase` for case insensitive matching in backend
- [x] Imply rule `event_type` using more robust category, service, product matching, and from EventID/EventCodes to determine appropriate field mappings
- [x] Pipeline testing
- [x] Backend testing
- [x] Confirm current field mapping and add more mappings for rule coverage
- [x] Add YARA-L v2.0 output format/converter in backend
- [ ] Add more robust field mapping logic
- [ ] Add $selection and $filter variables to YARA-L condition, and break out events into multiple lines based on $selection and $filter detection items for better readability

## 🚀 Latest Features

### Event Type Determination (New in v0.0.3)

- Improved event type determination logic in `determine_event_type` function
- Now considers both category and specific fields in the rule to accurately set the event type
- Supports various event types including process, network, file, authentication, and registry events

### Field Mapping Enhancements

- Introduced new field mappings for different event types
- Added separate mapping functions for common, process, network, file, authentication, and registry fields
- Improved flexibility and accuracy in field translations

### UDM Schema Validation

- Implemented `is_valid_udm_field` function to validate fields against the UDM schema
- Ensures that all mapped fields conform to the Universal Data Model (UDM) standard

### Pipeline Simplification

- Removed unnecessary transformations and postprocessing items
- Streamlined the pipeline to focus on core functionality

### Improved Error Handling

- Added `InvalidUDMFieldError` for better error reporting when encountering invalid UDM fields

### Code Optimization

- Refactored and optimized various utility functions
- Improved overall code structure and readability

### Testing Improvements

- Updated and expanded test cases to cover new functionality
- Enhanced test coverage for field mappings and UDM validation

These new features and improvements enhance the backend's ability to accurately convert Sigma rules to UDM-compliant queries, with better event type determination and more precise field mappings.

## 🔧 Processing Pipelines

The backend provides the following processing pipeline in `sigma.pipelines.secops`:

- `secops_udm_pipeline`: Converts Sigma rules into Google SecOps UDM (Unified Data Model) compatible format.

This pipeline performs the following transformations:

1. Determines the appropriate event type based on rule categories and fields
2. Maps Sigma field names to their UDM equivalents
3. Validates mapped fields against the UDM schema
4. Applies necessary transformations for UDM compatibility
5. Prepends `(metadata.event_type = <event_type>) AND` to the query if `prepend_metadata` is `True` and an event type applies

## 📤 Output Formats

The SecOps backend supports the following output formats:

- `default`: Plain Google SecOps UDM queries
- `yara_l`: YARA-L v2.0 output format (In Beta)

## 🗺️ Field Mappings

The backend includes comprehensive field mappings for various event types:

- Common fields (applicable to all event types, includes grouped fields)
- Process event fields
- Network event fields
- File event fields
- Authentication event fields
- Registry event fields
- DNS event fields
- Authentication event fields

These mappings ensure that Sigma rule fields are correctly translated to their UDM counterparts.

## 🤝 Contributing

Contributions to this backend are welcome. Please ensure your contributions align with the overall design of pySigma. Here are some ways you can contribute:

- Adding support for new event types
- Expanding field mappings
- Improving UDM schema validation
- Enhancing the YARA-L output format
- Writing additional tests

## 📄 License

This project is licensed under the LGPLv3 license.

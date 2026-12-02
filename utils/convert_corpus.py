"""Convert a directory of Sigma rules with this backend and save every result as JSON.

Use it to prove that a change does not alter the generated queries: run it on the
SigmaHQ rule set (https://github.com/SigmaHQ/sigma, the ``rules/`` directory)
before and after the change, then compare the two files.

    PYTHONHASHSEED=0 PYTHONPATH=. python utils/convert_corpus.py path/to/sigma/rules before.json
    # ...make the change...
    PYTHONHASHSEED=0 PYTHONPATH=. python utils/convert_corpus.py path/to/sigma/rules after.json
    cmp before.json after.json

``PYTHONHASHSEED`` must be set to the same value for both runs. The order of the
``metadata.event_type`` alternatives currently depends on Python's string hashing
(https://github.com/seanthegeek/pySigma-backend-secops/issues/3), so without a fixed
seed the two runs differ even when nothing changed.

Each output file also records the Python and pySigma versions it was made with,
so a comparison between two different environments is easy to spot.
"""

import argparse
import importlib.metadata
import json
import os
import pathlib
import platform
import sys

from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline

OUTPUT_FORMATS = ("default", "yara_l")


def convert_rules(rules_dir: pathlib.Path) -> dict[str, list[str] | str]:
    """Convert every ``*.yml`` file under ``rules_dir`` to each output format.

    Keys are ``"<path relative to rules_dir>:<format>"``. A value is the list of
    generated queries, or a string starting with ``"ERROR "`` when conversion failed.
    """
    results: dict[str, list[str] | str] = {}
    for path in sorted(rules_dir.rglob("*.yml")):
        text = path.read_text(encoding="utf-8")
        name = path.relative_to(rules_dir).as_posix()
        for output_format in OUTPUT_FORMATS:
            key = f"{name}:{output_format}"
            # A new backend and a freshly parsed collection for every conversion:
            # the pipeline changes the rule objects it converts, and convert_rule()
            # reuses the pipeline of its first call (issue #5).
            backend = SecOpsBackend(processing_pipeline=secops_udm_pipeline())
            try:
                results[key] = list(backend.convert(SigmaCollection.from_yaml(text), output_format))
            except Exception as error:  # noqa: BLE001 - deliberate: record every failure and keep going
                results[key] = f"ERROR {type(error).__name__}: {error}"
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("rules_dir", type=pathlib.Path, help="directory of Sigma rules (searched recursively)")
    parser.add_argument("output", type=pathlib.Path, help="JSON file to write")
    args = parser.parse_args()

    if "PYTHONHASHSEED" not in os.environ:
        parser.error("set PYTHONHASHSEED (for example PYTHONHASHSEED=0) so runs are comparable; see issue #3")

    results = convert_rules(args.rules_dir)
    document = {
        "environment": {
            "python": platform.python_version(),
            "pysigma": importlib.metadata.version("pysigma"),
            "pythonhashseed": os.environ["PYTHONHASHSEED"],
        },
        "results": results,
    }
    args.output.write_text(json.dumps(document, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    failed = sum(isinstance(value, str) for value in results.values())
    print(f"{len(results)} conversions, {failed} failed, written to {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())

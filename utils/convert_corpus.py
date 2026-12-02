"""Convert a directory of Sigma rules with this backend and save every result as JSON.

Use it to prove that a change does not alter the generated queries: run it on the
SigmaHQ rule set (https://github.com/SigmaHQ/sigma, the ``rules/`` directory)
before and after the change, then compare the two files. AGENTS.md has the full
procedure.

    PYTHONHASHSEED=0 uvx --python 3.14 --from poetry==2.5.2 poetry run python utils/convert_corpus.py \
        path/to/sigma/rules before.json

``PYTHONHASHSEED`` must be set to the same integer for both runs. The order of the
``metadata.event_type`` alternatives currently depends on Python's string hashing
(https://github.com/seanthegeek/pySigma-backend-secops/issues/3), so without a fixed
seed the two runs differ even when nothing changed. Python reads the variable when it
starts, so it has to be set on the command line, as above, and Python must not be
run with -I or -E, which make it ignore the variable.

Results are recorded per file, so a file holding several rules has one entry per
output format. Each output file also records the Python and pySigma versions and
where the backend was loaded from, so a comparison between different environments
is easy to spot.
"""

import argparse
import importlib.metadata
import json
import os
import pathlib
import platform
import sys

import sigma.backends.secops
from sigma.backends.secops import SecOpsBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.secops import secops_udm_pipeline

OUTPUT_FORMATS = ("default", "yara_l")
MAX_HASH_SEED = 4294967295  # the largest value Python accepts for PYTHONHASHSEED


def convert_rules(rule_files: list[pathlib.Path], rules_dir: pathlib.Path) -> dict[str, list[str] | str]:
    """Convert each rule file to each output format.

    Keys are ``"<path relative to rules_dir>:<format>"``. A value is the list of
    generated queries, or a string starting with ``"ERROR "`` when reading or
    converting the file failed.
    """
    results: dict[str, list[str] | str] = {}
    for path in rule_files:
        name = path.relative_to(rules_dir).as_posix()
        for output_format in OUTPUT_FORMATS:
            key = f"{name}:{output_format}"
            # A new backend and a freshly parsed collection for every conversion:
            # the pipeline changes the rule objects it converts, and convert_rule()
            # reuses the pipeline of its first call (issue #5).
            backend = SecOpsBackend(processing_pipeline=secops_udm_pipeline())
            try:
                text = path.read_text(encoding="utf-8")
                results[key] = list(backend.convert(SigmaCollection.from_yaml(text), output_format))
            except Exception as error:  # noqa: BLE001 - deliberate: record every failure and keep going
                results[key] = f"ERROR {type(error).__name__}: {error}"
    return results


def hash_seed_error() -> str | None:
    """Return why string hashing isn't fixed for a comparison, or None if it is."""
    if sys.flags.ignore_environment:
        return "Python was started with -I or -E, so it ignores PYTHONHASHSEED; run it without those options"
    value = os.environ.get("PYTHONHASHSEED")
    if value is None:
        return "set PYTHONHASHSEED to an integer (for example PYTHONHASHSEED=0) so runs are comparable; see issue #3"
    if not value.isdecimal() or int(value) > MAX_HASH_SEED:
        return f"PYTHONHASHSEED={value!r} isn't a plain integer; set it to an integer from 0 to {MAX_HASH_SEED}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Convert a directory of Sigma rules with this backend and save every result as JSON."
    )
    parser.add_argument("rules_dir", type=pathlib.Path, help="directory of Sigma rules (searched recursively)")
    parser.add_argument("output", type=pathlib.Path, help="JSON file to write")
    args = parser.parse_args()

    seed_problem = hash_seed_error()
    if seed_problem is not None:
        parser.error(seed_problem)
    if args.output.is_dir():
        parser.error(f"{args.output} is a directory; give a file name for the output")
    if not args.output.parent.is_dir():
        parser.error(f"the directory for {args.output} doesn't exist")
    if not args.rules_dir.is_dir():
        parser.error(f"{args.rules_dir} is not a directory")
    rule_files = sorted(path for path in args.rules_dir.rglob("*.yml") if path.is_file())
    if not rule_files:
        parser.error(f"no *.yml files found under {args.rules_dir}")

    results = convert_rules(rule_files, args.rules_dir)
    document = {
        "environment": {
            "backend_loaded_from": str(pathlib.Path(sigma.backends.secops.__file__).parent),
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

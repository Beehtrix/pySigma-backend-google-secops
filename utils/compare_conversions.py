"""Check that a change doesn't alter the queries this backend generates.

Converts every Sigma rule under a directory twice, in both output formats: once with
the code of a base git revision (default ``main``) and once with the code in your
working directory, uncommitted changes included. Then it compares the results and
lists every rule whose output differs.

    uvx --python 3.14 --from poetry==2.5.2 poetry run python utils/compare_conversions.py path/to/sigma/rules

Use the SigmaHQ rule set (https://github.com/SigmaHQ/sigma, the ``rules/`` directory).
The script exits 0 when every result matches, 1 when any differ, and 2 on a usage
error. ``--report FILE`` saves both sets of results as JSON for a closer look.

How it keeps the comparison fair:

- The base revision is checked out into a temporary git worktree, so your own
  checkout is never switched or modified.
- Both conversions run in child processes of the same Python, with the same
  installed dependencies, each loading the backend from its own tree. A child
  refuses to run if the backend it loaded comes from anywhere else.
- The script sets PYTHONHASHSEED for the children itself, because the order of
  ``metadata.event_type`` alternatives depends on string hashing
  (https://github.com/seanthegeek/pySigma-backend-secops/issues/3).

Both conversions use the dependencies installed in the current environment, so a
change to dependency versions is not compared by this script.
"""

import argparse
import importlib.metadata
import json
import os
import pathlib
import platform
import subprocess
import sys
import tempfile

HASH_SEED = "0"
OUTPUT_FORMATS = ("default", "yara_l")


def convert_tree(code_root: pathlib.Path, rules_dir: pathlib.Path) -> dict[str, list[str] | str]:
    """Convert every ``*.yml`` rule file under ``rules_dir`` with the backend in ``code_root``.

    Runs inside a child process whose PYTHONPATH starts with ``code_root``. Keys are
    ``"<path relative to rules_dir>:<format>"``; a value is the list of generated
    queries, or a string starting with ``"ERROR "`` when reading or converting failed.
    """
    import sigma.backends.secops
    from sigma.backends.secops import SecOpsBackend
    from sigma.collection import SigmaCollection
    from sigma.pipelines.secops import secops_udm_pipeline

    loaded_from = pathlib.Path(sigma.backends.secops.__file__).resolve()
    if code_root.resolve() not in loaded_from.parents:
        raise SystemExit(f"loaded the backend from {loaded_from}, not from {code_root}")

    results: dict[str, list[str] | str] = {}
    for path in sorted(p for p in rules_dir.rglob("*.yml") if p.is_file()):
        name = path.relative_to(rules_dir).as_posix()
        for output_format in OUTPUT_FORMATS:
            # A new backend and a freshly parsed rule for every conversion: the pipeline
            # changes the rule objects it converts, and convert_rule() reuses the
            # pipeline of its first call (issue #5).
            backend = SecOpsBackend(processing_pipeline=secops_udm_pipeline())
            try:
                text = path.read_text(encoding="utf-8")
                results[f"{name}:{output_format}"] = list(
                    backend.convert(SigmaCollection.from_yaml(text), output_format)
                )
            except Exception as error:  # noqa: BLE001 - deliberate: record every failure and keep going
                results[f"{name}:{output_format}"] = f"ERROR {type(error).__name__}: {error}"
    return results


def run_child(code_root: pathlib.Path, rules_dir: pathlib.Path, output: pathlib.Path) -> None:
    """Convert the rules with the backend in ``code_root`` in a fresh Python process."""
    env = dict(os.environ)
    env["PYTHONHASHSEED"] = HASH_SEED
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(code_root), env.get("PYTHONPATH")]))
    # -s keeps user site-packages out; the environment's own site-packages stay available.
    command = [sys.executable, "-s", __file__, "--child", str(code_root), str(rules_dir), str(output)]
    subprocess.run(command, env=env, check=True)


def git(*args: str, cwd: pathlib.Path) -> str:
    """Run a git command and return its standard output."""
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def main() -> int:
    if len(sys.argv) == 5 and sys.argv[1] == "--child":
        code_root, rules_dir, output = (pathlib.Path(arg) for arg in sys.argv[2:])
        output.write_text(json.dumps(convert_tree(code_root, rules_dir), sort_keys=True), encoding="utf-8")
        return 0

    parser = argparse.ArgumentParser(description="Check that a change doesn't alter the generated queries.")
    parser.add_argument("rules_dir", type=pathlib.Path, help="directory of Sigma rules (searched recursively)")
    parser.add_argument("--base", default="main", help="git revision to compare against (default: main)")
    parser.add_argument("--report", type=pathlib.Path, help="also save both sets of results to this JSON file")
    args = parser.parse_args()

    rules_dir = args.rules_dir.resolve()
    if not rules_dir.is_dir():
        parser.error(f"{args.rules_dir} is not a directory")
    if not any(p.is_file() for p in rules_dir.rglob("*.yml")):
        parser.error(f"no *.yml files found under {args.rules_dir}")
    if args.report is not None and not args.report.parent.is_dir():
        parser.error(f"the directory for {args.report} doesn't exist")

    repo = pathlib.Path(__file__).resolve().parent.parent
    try:
        base_commit = git("rev-parse", "--verify", "--quiet", f"{args.base}^{{commit}}", cwd=repo)
    except subprocess.CalledProcessError:
        parser.error(f"{args.base!r} is not a git revision in {repo}")

    with tempfile.TemporaryDirectory() as scratch_name:
        scratch = pathlib.Path(scratch_name)
        base_tree = scratch / "base"
        git("worktree", "add", "--detach", str(base_tree), base_commit, cwd=repo)
        try:
            print(f"Converting with {args.base} ({base_commit[:12]})...", file=sys.stderr)
            run_child(base_tree, rules_dir, scratch / "base.json")
            print("Converting with the working directory...", file=sys.stderr)
            run_child(repo, rules_dir, scratch / "head.json")
        finally:
            git("worktree", "remove", "--force", str(base_tree), cwd=repo)
        base = json.loads((scratch / "base.json").read_text(encoding="utf-8"))
        head = json.loads((scratch / "head.json").read_text(encoding="utf-8"))

    if args.report is not None:
        report = {
            "environment": {"python": platform.python_version(), "pysigma": importlib.metadata.version("pysigma")},
            "base": {"revision": args.base, "commit": base_commit, "results": base},
            "working_directory": {"results": head},
        }
        args.report.write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    changed = sorted(key for key in base.keys() | head.keys() if base.get(key) != head.get(key))
    for key in changed:
        print(f"differs: {key}")
    if changed:
        print(f"{len(changed)} of {len(base.keys() | head.keys())} conversions differ from {args.base}.")
        return 1
    print(f"All {len(base)} conversions match {args.base}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

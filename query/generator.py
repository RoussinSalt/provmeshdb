"""Resolve a request and export a self-contained Python execution script."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
from typing import Any

from .config import resolve_request
from .cypher import compile_queries, query_parameters


ROOT = Path(__file__).resolve().parent
MODULES = ("config", "cypher", "runtime", "backend")


def _pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def read_request(path: Path) -> dict:
    def invalid(value):
        raise ValueError(f"Non-finite JSON number is not allowed: {value}")
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_pairs, parse_constant=invalid)


def _json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def _portable_source(resolved: dict, queries: dict, sources: dict) -> str:
    payload = json.dumps({"resolved": resolved, "queries": queries, "sources": sources},
                         ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    script = '''#!/usr/bin/env python3
"""Generated query. Requires Python 3.10+ and the Neo4j Python driver for execution."""
import json
import sys
import types

_BUNDLE = json.loads(PAYLOAD_LITERAL)
_PACKAGE = "_portable_query"
_package = types.ModuleType(_PACKAGE)
_package.__path__ = []
sys.modules[_PACKAGE] = _package
for _name, _source in _BUNDLE["sources"].items():
    _module_name = _PACKAGE + "." + _name
    _module = types.ModuleType(_module_name)
    _module.__package__ = _PACKAGE
    _module.__file__ = "<embedded/" + _name + ".py>"
    sys.modules[_module_name] = _module
    exec(compile(_source, _module.__file__, "exec"), _module.__dict__)

if __name__ == "__main__":
    raise SystemExit(sys.modules[_PACKAGE + ".backend"].run_standalone(
        _BUNDLE["resolved"], _BUNDLE["queries"]))
'''
    return script.replace("PAYLOAD_LITERAL", repr(payload))


def generate(request: dict, destination: str | Path) -> Path:
    resolved = resolve_request(request)
    queries = {name: statement.rstrip() + "\n" for name, statement in compile_queries(resolved).items()}
    sources = {name: (ROOT / (name + ".py")).read_text(encoding="utf-8") for name in MODULES}
    script = _portable_source(resolved, queries, sources)
    compile(script, "run_query.py", "exec")
    output = Path(destination).expanduser().absolute()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.mkdir(exist_ok=False)
    try:
        _json(output / "query.json", request)
        _json(output / "resolved.json", resolved)
        (output / "run_query.py").write_text(script, encoding="utf-8")
        (output / "run_query.py").chmod(0o755)
        (output / "requirements.txt").write_text((ROOT / "requirements.txt").read_text(), encoding="utf-8")
        static_parameters = {"default": query_parameters(resolved)}
        if resolved["query"] == "Q3":
            static_parameters.update({f"stage_{i}": query_parameters(resolved, stage_index=i)
                                      for i in range(len(resolved["stages"]))})
        _json(output / "parameters.json", static_parameters)
        query_paths = {}
        for name, statement in queries.items():
            relative = Path("queries", *name.split(".")).with_suffix(".cypher")
            path = output / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(statement.rstrip() + "\n", encoding="utf-8")
            query_paths[name] = relative.as_posix()
        _json(output / "manifest.json", {
            "version": 1, "query": resolved["query"], "entrypoint": "run_query.py",
            "queries": query_paths,
            "source_sha256": {name: hashlib.sha256(value.encode()).hexdigest() for name, value in sources.items()},
            "query_sha256": {name: hashlib.sha256(value.encode()).hexdigest() for name, value in queries.items()},
            "script_sha256": hashlib.sha256(script.encode()).hexdigest(),
        })
    except BaseException:
        shutil.rmtree(output)
        raise
    return output


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Generate portable Q1-Q5 query scripts")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="List the five query types")
    example = commands.add_parser("example", help="Print a complete editable JSON template")
    example.add_argument("query", choices=[f"Q{i}" for i in range(1, 6)])
    build = commands.add_parser("generate", help="Generate a portable script and parameterized Cypher")
    build.add_argument("request", type=Path)
    build.add_argument("--out", type=Path, required=True, help="New output directory")
    inspect = commands.add_parser("inspect", help="Resolve a JSON request without connecting")
    inspect.add_argument("request", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "list":
            print("Q1  Backward trace\nQ2  Forward trace\nQ3  Connection search\nQ4  Risk-ranked expansion\nQ5  Budgeted subgraph")
        elif args.command == "example":
            print((ROOT / "templates" / (args.query + ".json")).read_text(), end="")
        else:
            request = read_request(args.request)
            if args.command == "inspect":
                resolved = resolve_request(request)
                print(json.dumps({"resolved": resolved, "queries": compile_queries(resolved)},
                                 ensure_ascii=False, indent=2, allow_nan=False))
            else:
                print(generate(request, args.out))
        return 0
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print(f"query: {exc}", file=sys.stderr)
        return 2

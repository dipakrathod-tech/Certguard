from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_IN = REPO_ROOT / "web" / "openapi.json"
DEFAULT_OUT = REPO_ROOT / "web" / "src" / "lib" / "schema.d.ts"


def _ts_type(schema: dict[str, Any]) -> str:
    if "$ref" in schema:
        return str(schema["$ref"]).rsplit("/", 1)[-1]
    if "const" in schema:
        return json.dumps(schema["const"])
    if "enum" in schema:
        return " | ".join(json.dumps(v) for v in schema["enum"])
    if "anyOf" in schema:
        parts = [_ts_type(opt) for opt in schema["anyOf"]]
        return " | ".join(dict.fromkeys(parts))
    if "oneOf" in schema:
        parts = [_ts_type(opt) for opt in schema["oneOf"]]
        return " | ".join(dict.fromkeys(parts))

    kind = schema.get("type")
    if isinstance(kind, list):
        return " | ".join(dict.fromkeys(_ts_type({**schema, "type": t}) for t in kind))
    if kind == "string":
        return "string"
    if kind in {"integer", "number"}:
        return "number"
    if kind == "boolean":
        return "boolean"
    if kind == "null":
        return "null"
    if kind == "array":
        item_type = _ts_type(schema.get("items", {}))
        return f"({item_type})[]" if " | " in item_type else f"{item_type}[]"
    if kind == "object":
        addl = schema.get("additionalProperties")
        if isinstance(addl, dict):
            return f"Record<string, {_ts_type(addl)}>"
        if addl is True:
            return "Record<string, unknown>"
        return "Record<string, unknown>"
    return "unknown"


def _render_schema(name: str, schema: dict[str, Any]) -> str:
    props = schema.get("properties")
    if not isinstance(props, dict):
        return f"export type {name} = {_ts_type(schema)}\n"
    required = set(schema.get("required", ()))
    lines = [f"export interface {name} {{"]
    for key, prop_schema in props.items():
        opt = "" if key in required else "?"
        lines.append(f"  {json.dumps(key) if not key.isidentifier() else key}{opt}: {_ts_type(prop_schema)}")
    lines.append("}")
    return "\n".join(lines) + "\n"


def render_typescript(openapi: dict[str, Any]) -> str:
    schemas = openapi.get("components", {}).get("schemas", {})
    chunks = [
        "// Generated from web/openapi.json by scripts/gen_ts_types.py. Do not edit by hand.\n"
    ]
    for name in sorted(schemas):
        chunks.append(_render_schema(name, schemas[name]))
    return "\n".join(chunks)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate TypeScript DTOs from OpenAPI")
    parser.add_argument("--input", type=Path, default=DEFAULT_IN)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    openapi = json.loads(args.input.read_text(encoding="utf-8"))
    rendered = render_typescript(openapi)
    if args.check:
        if not args.out.is_file():
            print(f"missing {args.out}", file=sys.stderr)
            return 1
        if args.out.read_text(encoding="utf-8") != rendered:
            print(f"{args.out} is out of date; run scripts/gen_ts_types.py", file=sys.stderr)
            return 1
        return 0

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(rendered, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

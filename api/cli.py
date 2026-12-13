# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 the llm-airlock contributors
"""`llm-airlock` — one command, four subcommands.

    llm-airlock demo       zero-config demo: synthetic DuckDB data + the web UI
    llm-airlock serve      run the boundary (web UI + JSON API) from the environment
    llm-airlock mcp        MCP server for Claude Desktop, Cursor, … (proxies a boundary)
    llm-airlock discover   classify a source locally and propose labels

Each subcommand lives with the code it drives; this module only dispatches,
so `llm-airlock discover` never imports the web app and `llm-airlock mcp` never
imports the boundary.
"""

from __future__ import annotations

import sys

USAGE = """usage: llm-airlock {demo,serve,mcp,discover} [options]

  demo       zero-config demo on synthetic DuckDB data (no database, no API key)
  serve      run the boundary (web UI + JSON API) configured from the environment
  mcp        MCP server (stdio or streamable-http) proxying a running boundary
  discover   classify a source locally and propose a labels file

Run `llm-airlock <command> --help` for the options of each command.
"""


def _serve(argv: list[str]) -> int:
    import argparse

    import uvicorn

    parser = argparse.ArgumentParser(prog="llm-airlock serve")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)
    uvicorn.run("api.main:app", host=args.host, port=args.port)
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        sys.stdout.write(USAGE)
        return 0 if argv else 2
    command, rest = argv[0], argv[1:]
    if command == "discover":
        from executor.discovery.cli import main as discover

        return discover(["discover", *rest])
    if command == "mcp":
        from api.mcp_server import main as mcp

        return mcp(rest)
    if command == "demo":
        from api.demo import main as demo

        return demo(rest)
    if command == "serve":
        return _serve(rest)
    sys.stderr.write(f"llm-airlock: unknown command {command!r}\n\n{USAGE}")
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

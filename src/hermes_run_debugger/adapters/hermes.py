"""Hermes host mapping: the only module in this plugin that touches the host.

What this adapter does and does not do:

* Declares **ordinary** surfaces with the Hermes Python plugin SDK: one CLI
  command tree, one slash command, five tools. No privileged capability is
  declared or needed.
* Declares **no hooks**. This build has no capture lane, and the host's
  ``pre_tool_call`` is fail-closed, so an observer there could block the user's
  agent. When a capture lane ships it will use validated non-policy result/API/
  session hooks and be advertised for the routes actually tested.
* Performs **no I/O at load time**. The store is opened on first use, in the
  serving profile's plugin data folder, and each profile has its own.
* Never reads credentials, config secrets, ``.env`` files or ``auth.json``.
* Never patches core behaviour, monkeypatches a registry, or re-implements a
  built-in tool.
"""

from __future__ import annotations

import contextlib
import io
import threading
from collections.abc import Callable, Mapping
from functools import partial
from pathlib import Path
from typing import Annotated, Any

from hermes_sdk import CliArgument, CliContext, CliResult, CommandContext, Plugin, SetupContext, ToolCall, ToolParams
from pydantic import ConfigDict, Field, model_validator

from ..cli import (
    TOOL_NAMES,
    Services,
    handle_slash,
    run_cli,
    tool_explain,
    tool_import,
    tool_replay,
    tool_status,
    tool_timeline,
)
from ..import_v1 import SUPPORTED_FORMATS
from ..settings import Settings

__all__ = ["PLUGIN_ID", "TOOL_NAMES", "build_services", "plugin"]

PLUGIN_ID = "agent-run-debugger"

#: Plugin-relative settings keys read from the profile's plugin settings.
SETTING_KEYS = (
    "capture_enabled",
    "live_read_enabled",
    "llm_enabled",
    "experiment_enabled",
    "import_max_bytes",
    "import_max_line_bytes",
    "import_max_events",
    "import_max_depth",
    "allow_partial",
    "retention_days",
    "retention_mode",
)

_HELP = "Import a selected agent trace, then show its timeline, diagnosis or inert replay."

plugin = Plugin()


# -- one set of services for each profile --------------------------------

_open: dict[Path, Services] = {}
_open_lock = threading.Lock()


def build_services(services: Any) -> Services:
    """The debugger's services over one profile's plugin data folder and settings."""
    raw = {key: value for key in SETTING_KEYS if (value := services.settings.get(key, None)) is not None}
    return Services(data_dir=Path(services.data_dir), settings=Settings.from_mapping(raw))


def _services_for(profile: Any) -> Services:
    key = Path(profile.data_dir)
    with _open_lock:
        services = _open.get(key)
        if services is None:
            services = _open[key] = build_services(profile)
        return services


def _close(data_dir: Path) -> None:
    with _open_lock:
        services = _open.pop(data_dir, None)
    if services is not None:
        services.close()


@plugin.setup
def _setup(ctx: SetupContext) -> None:
    ctx.on_cleanup(partial(_close, Path(ctx.services.data_dir)))


# -- tools ---------------------------------------------------------------
# The handlers read their arguments forgivingly, so the inputs take any value and
# keep only the declared names; the schema still tells the model what to send.


def _typed(kind: str, description: str, **extra: Any) -> Any:
    return Field(json_schema_extra={"type": kind, "description": description, **extra})


class _ImportInputs(ToolParams, extra="ignore"):
    files: Annotated[Any, _typed("array", "Absolute paths of the selected trace files.", items={"type": "string"})]
    format: Annotated[Any, _typed("string", "Source format. Omit to auto-detect the supported shapes.",
                                  enum=list(SUPPORTED_FORMATS))] = None
    allow_partial: Annotated[Any, _typed(
        "boolean",
        "Keep the valid prefix of a truncated final line, marked PARTIAL with an import gap. "
        "Default false: a truncated source is refused.",
    )] = None


class _RunInputs(ToolParams, extra="ignore"):
    model_config = ConfigDict(json_schema_extra={"required": ["run"]})

    run: Annotated[Any, _typed("string", "Run id returned by an earlier import.")] = None

    @model_validator(mode="before")
    @classmethod
    def _accept_run_id(cls, data: Any) -> Any:
        if isinstance(data, Mapping) and not data.get("run") and data.get("run_id"):
            return {**data, "run": data["run_id"]}
        return data


class _NoInputs(ToolParams, extra="ignore"):
    pass


def _tool(name: str, description: str, params: type[ToolParams], handler: Callable[[Any, Services], str]) -> None:
    def call(ctx: ToolCall, inputs: ToolParams) -> str:
        return handler(inputs.model_dump(exclude_none=True), _services_for(ctx.services))

    call.__name__ = name
    call.__doc__ = description
    call.__annotations__ = {"ctx": ToolCall, "inputs": params, "return": str}
    plugin.tool(call, toolset="rundebug")


_tool(
    "rundebug_import",
    "Import one or more explicitly selected trace files (agent-run-debugger format 'v1' or a "
    "Claude JSONL transcript). Reads only the files named here; directories and archives are "
    "refused. Nothing is executed and nothing leaves the machine.",
    _ImportInputs,
    tool_import,
)
_tool("rundebug_timeline", "Show the recorded timeline: order, provenance, gaps, ambiguity.", _RunInputs,
      tool_timeline)
_tool("rundebug_explain", "Explain a run: observed failures, ranked hypotheses, missing evidence.", _RunInputs,
      tool_explain)
_tool("rundebug_replay", "Inert replay of the recorded timeline. Executes nothing.", _RunInputs, tool_replay)
_tool(
    "rundebug_status",
    "Report the debugger's own state: imported runs, which lanes are implemented, which are refused, "
    "and the active bounds. No export route and no upload path exists here.",
    _NoInputs,
    tool_status,
)


# -- slash command -------------------------------------------------------


@plugin.command("rundebug", _HELP, args_hint="<import|timeline|explain|replay|status>", argument_mode="text")
def _slash(ctx: CommandContext, raw_args: str) -> str:
    return handle_slash(raw_args, _services_for(ctx.services))


# -- `hermes run-debug` --------------------------------------------------


def _run(ctx: CliContext, argv: list[str]) -> CliResult:
    """run_cli prints its answer. The plugin host does not show a plugin's own stdout, so hand it to the CLI."""
    services = build_services(ctx.services)
    out, finished = io.StringIO(), False
    try:
        with contextlib.redirect_stdout(out):
            status = run_cli(argv, services)
        finished = True
    finally:
        services.close()
        if not finished and out.getvalue():  # show what was said before it failed
            ctx.echo(out.getvalue().removesuffix("\n"))
    return CliResult(out.getvalue().removesuffix("\n"), status)


def _missing(args: Mapping[str, Any], *names: str) -> CliResult | None:
    missing = [f"--{name}" for name in names if not args.get(name)]
    if missing:
        return CliResult(f"error: the following arguments are required: {', '.join(missing)}", 2)
    return None


@plugin.cli_command("run-debug", _HELP)
def _cli_help(ctx: CliContext, args: Mapping[str, Any]) -> str:
    return _HELP


@plugin.cli_command(
    "run-debug import",
    "Import explicitly selected trace files.",
    arguments=(
        CliArgument("--file", repeat=True, help="Path to a selected trace file."),
        CliArgument("--format", choices=tuple(SUPPORTED_FORMATS)),
        CliArgument("--allow-partial", flag=True),
    ),
)
def _cli_import(ctx: CliContext, args: Mapping[str, Any]) -> CliResult:
    if refused := _missing(args, "file"):
        return refused
    argv = ["import"]
    for path in args["file"]:
        argv += ["--file", path]
    if args["format"]:
        argv += ["--format", args["format"]]
    if args["allow_partial"]:
        argv.append("--allow-partial")
    return _run(ctx, argv)


def _run_command(name: str, help_text: str, *extra: CliArgument) -> None:
    def handle(ctx: CliContext, args: Mapping[str, Any]) -> CliResult:
        if refused := _missing(args, "run"):
            return refused
        argv = [name, "--run", args["run"]]
        if args.get("json"):
            argv.append("--json")
        return _run(ctx, argv)

    plugin.cli_command(f"run-debug {name}", help_text, arguments=(CliArgument("--run"), *extra))(handle)


_run_command("timeline", "Show the recorded timeline.")
_run_command("explain", "Show observed failures, hypotheses and missing evidence.", CliArgument("--json", flag=True))
_run_command("replay", "Inert replay of the recorded timeline.")


@plugin.cli_command(
    "run-debug export",
    "Write a private report (operator CLI only).",
    arguments=(
        CliArgument("--run"),
        CliArgument("--out"),
        CliArgument("--format", choices=("markdown", "json", "html")),
    ),
)
def _cli_export(ctx: CliContext, args: Mapping[str, Any]) -> CliResult:
    if refused := _missing(args, "run", "out"):
        return refused
    argv = ["export", "--run", args["run"], "--out", args["out"]]
    if args["format"]:
        argv += ["--format", args["format"]]
    return _run(ctx, argv)


@plugin.cli_command("run-debug status", "Show debugger status.")
def _cli_status(ctx: CliContext, args: Mapping[str, Any]) -> CliResult:
    return _run(ctx, ["status"])

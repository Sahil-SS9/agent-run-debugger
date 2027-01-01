"""Directory-plugin entry point for the Agent Run Debugger.

Hermes loads a directory plugin by mounting this file as ``hermes_plugins.<slug>``
with ``submodule_search_locations=[plugin_dir]``. The plugin directory is NOT on
``sys.path``, so the sibling package is imported relatively here. A caller that
imports this file without package context (pytest treats a repo root holding
``__init__.py`` as a package and may import it standalone) gets no declarations.

Importing it only reads the declarations: no host state, no file write, no
capture, no network. The store is opened when a surface is first used.
"""

from __future__ import annotations

from .src.hermes_run_debugger.adapters.hermes import plugin

__all__ = ["plugin"]

"""The repo root holds ``__init__.py``, the Hermes entry point, which imports the Hermes plugin SDK.

The offline test lanes run without Hermes, so pytest collects the root as a plain directory: it is not a test
package, and collecting it as one would import the entry point. Registered as a plugin because pytest asks the
hooks of the folder above, not these, how to collect a directory. (Kept here, not at the root: a root conftest
is imported as part of the root package, which is the import being avoided.)
"""

from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]


class _PlainRepoRoot:
    def pytest_collect_directory(self, path, parent):
        if path == _ROOT:
            return pytest.Dir.from_parent(parent, path=path)
        return None


def pytest_configure(config):
    config.pluginmanager.register(_PlainRepoRoot(), "plain-repo-root")

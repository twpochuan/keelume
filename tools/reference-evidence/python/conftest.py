"""Explicit observation-only plugin: one pytest process, no collection changes."""
import hashlib
import importlib.metadata
import json
import os
import pathlib
import platform
import sys

import pytest
import pytest_reportlog.plugin


def _digest(path):
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _tools():
    python = pathlib.Path(sys.executable).resolve()
    pytest_source = pathlib.Path(pytest.__file__).resolve()
    reportlog_source = pathlib.Path(pytest_reportlog.plugin.__file__).resolve()
    return {
        "python": {"version": platform.python_implementation() + " " + platform.python_version(), "source": "same_pytest_process", "path": str(python), "digest": _digest(python)},
        "pytest": {"version": pytest.__version__, "source": "same_pytest_process", "path": str(pytest_source), "digest": _digest(pytest_source)},
        "pytest_reportlog": {"version": importlib.metadata.version("pytest-reportlog"), "source": "same_pytest_process", "path": str(reportlog_source), "digest": _digest(reportlog_source)},
    }


_SNAPSHOT = os.environ.get("KEELUME_REFERENCE_SNAPSHOT")


def _write(event, mode="a"):
    if _SNAPSHOT is not None:
        with open(_SNAPSHOT, mode, encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n")
            stream.flush()


def pytest_configure(config):
    # Metadata is observed inside the same process, including the actual
    # optimize flag. This hook does not set options, register tests or outcomes.
    if _SNAPSHOT is not None:
        _write({"schema_version": 1, "kind": "collection_start", "optimize": sys.flags.optimize, "tool_observations": _tools(), "invocation_args": list(config.invocation_params.args)}, "x")


def pytest_itemcollected(item):
    _write({"kind": "itemcollected", "node_id": item.nodeid})


def pytest_deselected(items):
    _write({"kind": "deselected", "node_ids": [item.nodeid for item in items]})


def pytest_collection_finish(session):
    # Do not use testscollected: pytest sets it after this hook. Reaching this
    # hook is an inventory observation, never a successful-collection verdict.
    _write({"kind": "collection_finish", "selected": [item.nodeid for item in session.items]})

"""
app.core.config_loader Docstring
"""
from __future__ import annotations

import importlib.abc
import importlib.util
import os
from types import ModuleType


def load_config_module(path: str) -> ModuleType:
    if not os.path.exists(path):
        raise FileNotFoundError(f"Config file not found: {path}")
    spec = importlib.util.spec_from_file_location("data.config._config", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Failed to create spec/loader for: {path}")
    module = importlib.util.module_from_spec(spec)
    assert isinstance(spec.loader, importlib.abc.Loader)
    spec.loader.exec_module(module)
    return module

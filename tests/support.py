from __future__ import annotations

import importlib
import os
from types import ModuleType


def submission_module(part: str) -> ModuleType:
    package = os.environ.get("CS357_SUBMISSION_PACKAGE", "student")
    return importlib.import_module(f"{package}.{part}")

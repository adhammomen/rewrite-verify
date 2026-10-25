from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from fixtures.make_fixtures import generate


@pytest.fixture(scope="session")
def fixtures_root(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("rv") / "fx"
    generate(root)
    return root


@pytest.fixture(scope="session")
def manifest(fixtures_root: Path) -> dict[str, dict[str, Any]]:
    entries = json.loads((fixtures_root / "manifest.json").read_text(encoding="utf-8"))
    return {e["name"]: e for e in entries}

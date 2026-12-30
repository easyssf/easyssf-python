"""Makes the support module of these tests importable, which the import mode of the workspace
(importlib) does not do by itself, gives every test a transmitter, and runs every test once for
each place a transmitter keeps its state in, see ``transmitter_support.BACKENDS``."""

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import transmitter_support
from transmitter_support import Fixture, new_fixture


@pytest.fixture(params=transmitter_support.BACKENDS, autouse=True)
def backend(request: pytest.FixtureRequest) -> Iterator[str]:
    transmitter_support.backend = str(request.param)
    yield transmitter_support.backend
    transmitter_support.backend = "memory"
    transmitter_support.dispose_engines()


@pytest.fixture(scope="session", autouse=True)
def _containers() -> Iterator[None]:
    yield
    transmitter_support.stop_containers()


@pytest.fixture
def fixture(backend: str) -> Fixture:
    return new_fixture()

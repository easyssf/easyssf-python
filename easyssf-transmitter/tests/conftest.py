"""Makes the support module of these tests importable, which the import mode of the workspace
(importlib) does not do by itself, and gives every test a transmitter."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from transmitter_support import Fixture, new_fixture


@pytest.fixture
def fixture() -> Fixture:
    return new_fixture()

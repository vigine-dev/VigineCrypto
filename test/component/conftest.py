"""The steps and helpers shared by the component scenarios of VigineCrypto (test/component/<part>)."""
import pathlib
import types

import pytest

pytest_plugins = ["vigine_teststeps.tags"]

REPOSITORY = pathlib.Path(__file__).resolve().parents[2]


@pytest.fixture
def driver():
    """The helpers of this file for the steps of a part, which cannot import this file by name: pytest keeps several
    files called conftest apart."""
    return types.SimpleNamespace(repository=REPOSITORY)


@pytest.fixture
def world():
    """What the steps of one scenario hand on to each other."""
    return {}

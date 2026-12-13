"""The component scenarios of VigineCrypto as the engine uses it (REQ_CRYPTO_uses_*): the program viginecrypto_uses of
the build (test/component/uses/program) is run with one command and the JSON line it prints is read. The helpers of
test/component/conftest.py come by the fixtures `driver` and `world`."""
import json
import os
import pathlib
import subprocess

import pytest
from pytest_bdd import given, parsers, then, when

PROGRAM = "viginecrypto_uses" + (".exe" if os.name == "nt" else "")
RUN_WAIT = 120


def the_program(repository):
    """The program: the one VIGINECRYPTO_USES names, else the newest of the repository's build."""
    named = os.environ.get("VIGINECRYPTO_USES")
    if named:
        return pathlib.Path(named)
    found = [file for file in (repository / "build").rglob(PROGRAM) if file.is_file() and os.access(file, os.X_OK)]
    if not found:
        pytest.fail(f"no program {PROGRAM} in {repository / 'build'}: build the tree first, or set VIGINECRYPTO_USES")
    return max(found, key=lambda file: file.stat().st_mtime)


@given("the uses program of the build")
def the_uses_program(world, driver):
    world["program"] = the_program(driver.repository)


@when(parsers.parse('it runs "{command}"'))
def it_runs(world, command):
    done = subprocess.run([str(world["program"]), command], capture_output=True, text=True, timeout=RUN_WAIT, check=False)
    lines = [line for line in done.stdout.splitlines() if line.startswith("{")]
    assert done.returncode == 0 and lines, f"{PROGRAM} {command} ended with {done.returncode}: {(done.stdout + done.stderr)[-600:]}"
    world["said"] = json.loads(lines[-1])


@then(parsers.parse('it says "{field}" is true'))
def it_says_true(world, field):
    assert world["said"].get(field) is True, f"{field} is {world['said'].get(field)!r} in {world['said']}"


@then(parsers.parse('it says "{field}" is {count:d}'))
def it_says_count(world, field, count):
    assert world["said"].get(field) == count, f"{field} is {world['said'].get(field)!r}, not {count}, in {world['said']}"

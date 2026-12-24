"""What the library gives for bytes named in advance (REQ_CRYPTO_values_*, REQ_CRYPTO_uses_008): the program
viginecrypto_values of the build (test/component/values/program) does one operation a run and says in hexadecimal what it
got; the expected bytes stand in the scenarios, taken from the standards. The helpers of test/component/conftest.py come
by the fixtures `driver` and `world`."""
import hashlib
import hmac
import os
import pathlib
import re
import subprocess

import pytest
from pytest_bdd import given, parsers, then, when
from vigine_teststeps import network

PROGRAM = "viginecrypto_values" + (".exe" if os.name == "nt" else "")
RUN_WAIT = 60
SCALARS = {"A": "43dd0fd7215bdcb482879fca3220c6a968e66d70b1356cac18bb26c84a78d729",
           "B": "dcb60106f276b02606d8ef0a328c02e4b629f84f89786af5befb0bc75b6e66be"}
SHARE = 65


def the_program(repository):
    """The program: the one VIGINECRYPTO_VALUES names, else the newest of the repository's build."""
    named = os.environ.get("VIGINECRYPTO_VALUES")
    if named:
        return pathlib.Path(named)
    found = [file for file in (repository / "build").rglob(PROGRAM) if file.is_file() and os.access(file, os.X_OK)]
    if not found:
        pytest.fail(f"no program {PROGRAM} in {repository / 'build'}: build the tree first, or set VIGINECRYPTO_VALUES")
    return max(found, key=lambda file: file.stat().st_mtime)


@pytest.fixture
def ask(driver):
    """What the library gives for one order: pairs of a name and what was said of it."""
    def _ask(*words):
        run = subprocess.run([str(the_program(driver.repository)), *map(str, words)], capture_output=True, text=True,
                             timeout=RUN_WAIT, check=False, env=network.environment_beside())
        assert run.returncode == 0, f"{PROGRAM} {words[0]} ended with {run.returncode}: {run.stderr[-600:]}"
        return [tuple(line.split(" ", 1)) for line in run.stdout.splitlines()]
    return _ask


def of_the_table(rows):
    """Names and values in their order; a value too long for one row goes on in the next one of the same name, and
    `NN*COUNT` is a byte that repeats."""
    values = {}
    for name, value in rows:
        byte, _, count = value.partition("*")
        values[name] = values.get(name, "") + byte * int(count or 1)
    return values


def named_bytes(text):
    return "".join(byte * int(count or 1) for byte, count in re.findall(r"([0-9a-f]+)(?:\*(\d+))?", text))


@when(parsers.parse('the library is asked to "{order}"'))
def is_asked(world, ask, order, datatable):
    world["gave"] = dict(ask(order, *of_the_table(datatable).values()))


@then("it gives")
def it_gives(world, datatable):
    assert world["gave"] == of_the_table(datatable), f"it gives {world['gave']}"


@when(parsers.parse("the library hashes {count:d} bytes counted from 0 to 250 and again"))
def it_hashes(world, ask, count):
    world["gave"] = dict(ask("hash", count))


@then(parsers.re(r'the hash is "(?P<wanted>[0-9a-f]+)"'))
def the_hash_is(world, wanted):
    assert world["gave"] == {"hash": wanted}, f"it gives {world['gave']}"


# -- keys derived from a secret --

@when(parsers.re(r'a key of (?P<length>\d+) bytes is derived from the secret "(?P<secret>[^"]*)"'))
def a_key_is_derived(world, ask, length, secret):
    world["asked"] = (named_bytes(secret), int(length))
    world["gave"] = dict(ask("derive", named_bytes(secret) or "-", "-", "-", length))


def derived_elsewhere(secret, length):
    """HKDF-SHA256 (RFC 5869) with no salt and no words of its use, by Python."""
    drawn, key, block = hmac.new(bytes(32), bytes.fromhex(secret), hashlib.sha256).digest(), b"", b""
    for number in range(1, 256):
        block = hmac.new(drawn, block + bytes([number]), hashlib.sha256).digest()
        key += block
    return key[:length].hex()


@then("the key is the one Python derives")
def the_key_of_python(world):
    wanted = derived_elsewhere(*world["asked"])
    assert world["gave"]["key"] == wanted, f"it gives {len(world['gave']['key']) // 2} bytes, {world['gave']['key'][:64]}…"


@then("no key is given")
def no_key(world):
    assert world["gave"] == {"key": "nothing"}, f"it gives {world['gave']['key'][:64]}…"


# -- what comes from the other end --

@when(parsers.re(r'a secret is agreed with somebody whose key is "(?P<key>[^"]+)"'))
def agreed_with(world, ask, key):
    world["gave"] = dict(ask("agree", "77" * 32, named_bytes(key)))


@then("no secret is agreed")
def no_secret(world):
    assert world["gave"]["secret"] == "nothing", f"it gives the secret {world['gave']['secret']}"


@when(parsers.re(r'the side A of a pairing gets (?P<share>its own share|the share "[^"]+") from the other side'))
def gets_a_share(world, ask, share):
    side = ("pair", "A", "11" * 32, b"lamp".hex(), b"shelf".hex(), SCALARS["A"])
    own = dict(ask(*side))["share"]
    assert len(own) == 2 * SHARE, f"a share of {len(own) // 2} bytes"
    world["gave"] = dict(ask(*side, own if share == "its own share" else named_bytes(share.split('"')[1])))


@then("the pairing gives no key")
def no_key_of_a_pairing(world):
    assert world["gave"]["key"] == "nothing", f"it gives {world['gave']}"


@when(parsers.re(r'a pairing is begun with the password "(?P<password>[^"]+)"'))
def begun_with(world, ask, password):
    world["gave"] = dict(ask("pair", "A", named_bytes(password), b"lamp".hex(), b"shelf".hex(), SCALARS["A"]))


@then("the pairing does not begin")
def does_not_begin(world):
    assert world["gave"] == {"share": "nothing"}, f"it gives {world['gave']}"


@when(parsers.re(r'a secret is made for somebody whose post-quantum key is all "(?P<byte>[0-9a-f]{2})"'))
def made_for(world, ask, byte):
    world["gave"] = dict(ask("encapsulate-for", byte))


@then("no secret is made")
def none_is_made(world):
    assert world["gave"] == {"ciphertext": "nothing"}, f"it gives {len(world['gave']['ciphertext']) // 2} bytes"


# -- two sides of a pairing --

SIDE = r'for "(?P<purpose>[^"]+)" by the code "(?P<code>[^"]+)", A named "(?P<first>[^"]+)" and B named "(?P<second>[^"]+)"'


def of_a_side(ask, role, purpose, code, first, second):
    password = dict(ask("password", purpose, code))["password"]
    return ("pair", role, password, first.encode().hex(), second.encode().hex(), SCALARS[role])


@given(parsers.re("one machine is A of a pairing " + SIDE))
def one_machine(world, ask, purpose, code, first, second):
    world["A"] = of_a_side(ask, "A", purpose, code, first, second)


@when(parsers.re("another machine is B of a pairing " + SIDE))
def another_machine(world, ask, purpose, code, first, second):
    world["B"] = of_a_side(ask, "B", purpose, code, first, second)
    shares = {role: dict(ask(*world[role]))["share"] for role in "AB"}
    world["ends"] = [dict(ask(*world["A"], shares["B"])), dict(ask(*world["B"], shares["A"]))]


@then("each has the key and the confirmations of the other")
def they_agree(world):
    one, other = ({name: end[name] for name in ("key", "confirmation-a", "confirmation-b")} for end in world["ends"])
    assert one == other and "nothing" not in one.values(), f"A has {one}, B has {other}"


@then("neither takes the confirmation of the other, and their keys differ")
def they_do_not_agree(world):
    one, other = world["ends"]
    alike = [name for name in ("key", "confirmation-a", "confirmation-b") if one[name] == other[name]]
    assert not alike, f"both have the same {alike}: {one}"


# -- a secret carried to the holder of a key --

@when(parsers.re(r"a secret is carried by ML-KEM, (?P<changed>nothing|the byte \d+) of what is sent changed"))
def carried(world, ask, changed):
    world["gave"] = dict(ask("encapsulate", "-" if changed == "nothing" else changed.split()[-1]))


@then(parsers.re(r"it opens to (?P<which>the secret that was sent|another secret of 32 bytes)"))
def it_opens_to(world, which):
    sent, opened = world["gave"]["sent"], world["gave"]["opened"]
    assert re.fullmatch("[0-9a-f]{64}", opened), f"it opens to {opened!r}"
    assert (sent == opened) == (which == "the secret that was sent"), f"sent {sent}, opened {opened}"


# -- random bytes --

@when(parsers.parse("{count:d} buffers of {size:d} zero bytes are filled at random"))
def filled(world, ask, count, size):
    world["draws"] = [bytes.fromhex(drawn) for _, drawn in ask("draw", count, size)]
    assert [len(one) for one in world["draws"]] == [size] * count


@then("no two of them are alike")
def none_alike(world):
    assert len(set(world["draws"])) == len(world["draws"]), "two draws are alike"


@then("no place in them is left as it was")
def no_place_is_left(world):
    left = [place for place, values in enumerate(zip(*world["draws"])) if set(values) == {0}]
    assert not left, f"these places are zero in every buffer: {left}"

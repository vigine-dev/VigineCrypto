"""TLS between two ends on this machine and the compare in constant time (REQ_CRYPTO_tls_*, REQ_CRYPTO_compare_*): the
program viginecrypto_tls of the build (test/component/tls/program) is one end of a connection, and the other end is the
same program or the TLS of Python. The certificates are made by the scenario, and nothing leaves the machine. The
helpers of test/component/conftest.py come by the fixtures `driver` and `world`."""
import contextlib
import os
import pathlib
import socket
import ssl
import struct
import subprocess
import threading

import pytest
from pytest_bdd import given, parsers, then, when
from vigine_teststeps import network

PROGRAM = "viginecrypto_tls" + (".exe" if os.name == "nt" else "")
RUN_WAIT = 60
HOST = "localhost"
NO_FAREWELL = struct.pack("ii" if os.name != "nt" else "hh", 1, 0)  # close() then resets the connection
PHRASE = b"what the two ends tell each other is theirs alone; "
VERSIONS = {"1.2": ssl.TLSVersion.TLSv1_2, "1.3": ssl.TLSVersion.TLSv1_3}


def the_program(repository):
    """The program: the one VIGINECRYPTO_TLS names, else the newest of the repository's build."""
    named = os.environ.get("VIGINECRYPTO_TLS")
    if named:
        return pathlib.Path(named)
    found = [file for file in (repository / "build").rglob(PROGRAM) if file.is_file() and os.access(file, os.X_OK)]
    if not found:
        pytest.fail(f"no program {PROGRAM} in {repository / 'build'}: build the tree first, or set VIGINECRYPTO_TLS")
    return max(found, key=lambda file: file.stat().st_mtime)


@pytest.fixture
def start(driver, request):
    """Starts the program with these words in the home of the run; it is ended with the scenario."""
    def _start(*words):
        run = subprocess.Popen([str(the_program(driver.repository)), *map(str, words)], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=network.environment_beside())
        request.addfinalizer(lambda: ended(run))
        return run
    return _start


def ended(run):
    if run.poll() is None:
        run.kill()
    run.communicate()


@pytest.fixture
def ask(start):
    """What a run of the program says from its start to its end."""
    def _ask(*words):
        run = start(*words)
        said, complained = run.communicate(timeout=RUN_WAIT)
        assert run.returncode == 0, f"{PROGRAM} {words[0]} ended with {run.returncode}: {complained[-600:]}"
        return said.splitlines()
    return _ask


# -- certificates --

@given(parsers.parse('a certificate the library made for "{host}"'))
def a_certificate(tmp_path, ask, host):
    ask("certificate", host, tmp_path / f"{host}.pem", tmp_path / f"{host}.key")


@given("another certificate the library made for the same host")
def another_certificate(tmp_path, ask):
    ask("certificate", HOST, tmp_path / "other.pem", tmp_path / "other.key")


@given("a file that is no certificate")
def no_certificate(tmp_path):
    (tmp_path / "broken.pem").write_text("a letter, and no certificate\n", encoding="ascii")


# -- the server --

def said_port(run):
    line = run.stdout.readline()
    assert line.startswith("port "), f"the server says {line!r} and no port: {run.stderr.read()[-400:] if not line else ''}"
    return int(line.split()[1])


@given("a server of the library with that certificate")
@given("a server of the library with that certificate that gives a text back")
def a_server(world, tmp_path, start):
    world["text"] = tmp_path / "text"
    world["text"].write_bytes(PHRASE * 8000)
    world["server"] = start("server", tmp_path / f"{HOST}.pem", tmp_path / f"{HOST}.key", world["text"].stat().st_size)
    world["port"] = said_port(world["server"])


@given("a server of the library with that certificate that closes after the handshake")
def a_server_that_closes(world, tmp_path, start):
    world["server"] = start("server", tmp_path / f"{HOST}.pem", tmp_path / f"{HOST}.key", 0)
    world["port"] = said_port(world["server"])


@given("a server of the library with that certificate and the key of the other")
def a_server_with_another_key(world, tmp_path, start):
    world["server"] = start("server", tmp_path / f"{HOST}.pem", tmp_path / "other.key", 0)
    world["port"] = said_port(world["server"])


@given(parsers.re(r"a server of Python with that certificate that speaks TLS (?P<version>1\.[23]) alone"))
def a_server_of_python(world, tmp_path, request, version):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / f"{HOST}.pem", tmp_path / f"{HOST}.key")
    context.minimum_version = context.maximum_version = VERSIONS[version]
    world["text"] = tmp_path / "text"
    world["text"].write_bytes(PHRASE * 100)
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(RUN_WAIT)
    request.addfinalizer(listener.close)
    world["port"] = listener.getsockname()[1]

    def serve():
        with contextlib.suppress(OSError):  # a client that refuses closes its end
            plain, _ = listener.accept()
            plain.settimeout(RUN_WAIT)
            with plain, context.wrap_socket(plain, server_side=True) as stream:
                left = world["text"].stat().st_size
                while left and (part := stream.recv(65536)):
                    stream.sendall(part)
                    left -= len(part)
                stream.recv(1)
    threading.Thread(target=serve, daemon=True).start()


def broken_off(connection):
    connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, NO_FAREWELL)
    connection.close()


@given("a server that breaks each connection off at once")
def a_server_that_breaks_off(world, request):
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(RUN_WAIT)
    request.addfinalizer(listener.close)
    world["port"] = listener.getsockname()[1]
    threading.Thread(target=lambda: broken_off(listener.accept()[0]), daemon=True).start()


# -- the way between them --

@given("somebody on the way between them who keeps all that passes")
def somebody_on_the_way(world, request):
    """A relay: the client connects to it, and it connects to the server."""
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(RUN_WAIT)
    request.addfinalizer(listener.close)
    behind, world["port"], world["kept"] = world["port"], listener.getsockname()[1], bytearray()

    def carry(source, target):
        with contextlib.suppress(OSError):
            while part := source.recv(65536):
                world["kept"] += part
                target.sendall(part)
            target.shutdown(socket.SHUT_WR)

    def relay():
        with contextlib.suppress(OSError):
            near, _ = listener.accept()
            with near, socket.create_connection(("127.0.0.1", behind), timeout=RUN_WAIT) as far:
                back = threading.Thread(target=carry, args=(far, near), daemon=True)
                back.start()
                carry(near, far)
                back.join(RUN_WAIT)
    threading.Thread(target=relay, daemon=True).start()


# -- the client --

def connect(world, ask, tmp_path, host=HOST, trust="certificate", file=f"{HOST}.pem"):
    world["client"] = ask("client", world["port"], host, trust, tmp_path / file, world.get("text", "write"))


@when("a client of the library that trusts it sends the text")
@when("a client of the library that trusts it connects")
def the_client_sends(world, ask, tmp_path):
    connect(world, ask, tmp_path)


@when(parsers.parse('a client of the library that trusts it asks for the host "{host}"'))
def the_client_asks_for(world, ask, tmp_path, host):
    connect(world, ask, tmp_path, host=host)


@when("a client of the library that trusts it asks for no host")
def the_client_asks_for_none(world, ask, tmp_path):
    connect(world, ask, tmp_path, host="nobody")


TRUST = {"that certificate": ("certificate", f"{HOST}.pem"), "the other certificate": ("certificate", "other.pem"),
         "a file that is no certificate": ("certificate", "broken.pem"),
         "the file of that certificate as its roots": ("roots", f"{HOST}.pem"),
         "the file of the other certificate as its roots": ("roots", "other.pem"),
         "a file of roots that is not there": ("roots", "none.pem"), "the roots of the system": ("system", "none.pem")}


@when(parsers.re("a client of the library that trusts (?P<what>" + "|".join(TRUST) + ") connects"))
def the_client_trusts(world, ask, tmp_path, what):
    trust, file = TRUST[what]
    connect(world, ask, tmp_path, trust=trust, file=file)


@when(parsers.re(r"a client of Python that trusts it, for that host, and speaks TLS (?P<version>1\.[23]) alone connects"))
def a_client_of_python(world, tmp_path, version):
    context = ssl.create_default_context(cafile=str(tmp_path / f"{HOST}.pem"))
    context.minimum_version = context.maximum_version = VERSIONS[version]
    text = world["text"].read_bytes()
    try:
        with (socket.create_connection(("127.0.0.1", world["port"]), timeout=RUN_WAIT) as plain,
              context.wrap_socket(plain, server_hostname=HOST) as stream):
            stream.sendall(text)
            back = b""
            while len(back) < len(text) and (part := stream.recv(65536)):
                back += part
            world["client"] = ["connected", "its text came back" if back == text else "its text did not come back"]
    except ssl.SSLError as why:
        world["client"] = [f"refused: {why}"]


@when(parsers.re("a client of the library connects, the server closes, and the client (?P<does>writes on|says farewell)"))
def after_the_server_closed(world, tmp_path, start, does):
    run = start("client", world["port"], HOST, "certificate", tmp_path / f"{HOST}.pem",
                "write" if does == "writes on" else "farewell")
    said = run.stdout.readline().strip()
    assert said == "connected", f"the client says {said!r}: {run.stderr.read()[-400:] if not said else ''}"
    world["server"].communicate(timeout=RUN_WAIT)
    rest, _ = run.communicate("the server has closed\n", timeout=RUN_WAIT)
    world["client"], world["ended with"] = [said, *rest.splitlines()], run.returncode


@when("a client connects and breaks the connection off at once")
def a_client_breaks_off(world):
    broken_off(socket.create_connection(("127.0.0.1", world["port"]), timeout=RUN_WAIT))


# -- what came of it --

@then("its text came back")
def the_text_came_back(world):
    assert world["client"] == ["connected", "its text came back"], f"the client says {world['client']}"


@then("nothing of the text stands in what passed")
def nothing_on_the_way(world):
    assert len(world["kept"]) > world["text"].stat().st_size, f"only {len(world['kept'])} bytes passed"
    assert PHRASE[:12] not in world["kept"], "the text passed as it is"


@then("the client refuses the connection")
def the_client_refuses(world):
    assert len(world["client"]) == 1 and world["client"][0].startswith("refused: "), f"the client says {world['client']}"


@then(parsers.parse('the client refuses the connection, for "{why}"'))
def the_client_refuses_for(world, why):
    the_client_refuses(world)
    assert why in world["client"][0], f"the client says {world['client']}, and nothing of {why!r}"


def the_server_said(world):
    if "server said" not in world:
        said, complained = world["server"].communicate(timeout=RUN_WAIT)
        assert world["server"].returncode == 0, f"the server ended with {world['server'].returncode}: {complained[-400:]}"
        world["server said"] = said.splitlines()
    return world["server said"]


@then("the server refuses the connection")
def the_server_refuses(world):
    said = the_server_said(world)
    assert len(said) == 1 and said[0].startswith("refused:"), f"the server says {said}"


@then("the server has read nothing")
def the_server_read_nothing(world):
    said = the_server_said(world)
    assert "gave the text back" not in said, f"the server says {said}"


@then(parsers.re("the (?P<end>client|server) says why"))
def an_end_says_why(world, end):
    said = world["client"] if end == "client" else the_server_said(world)
    assert said[0].removeprefix("refused:").strip(), f"the {end} says {said[0]!r} and no reason"


@then("a write of the client fails, and the client lives on")
def a_write_fails(world):
    assert world["ended with"] == 0 and world["client"][-1] == "a write failed", \
        f"the client says {world['client']} and ended with {world['ended with']}"


@then("the client lives on")
def the_client_lives_on(world):
    assert world["ended with"] == 0 and world["client"][-1] == "said farewell", \
        f"the client says {world['client']} and ended with {world['ended with']}"


@when("the library counts the root certificates of the system")
def counts_the_roots(world, ask):
    world["count"] = int(ask("roots")[0])


@then("there is at least one")
def at_least_one(world):
    assert world["count"] >= 1, "it finds none"


# -- the compare --

@when(parsers.re('"(?P<left>[^"]*)" is compared with "(?P<right>[^"]*)"'))
def compared(world, ask, tmp_path, left, right):
    (tmp_path / "left").write_text(left, encoding="utf-8")
    (tmp_path / "right").write_text(right, encoding="utf-8")
    world["said"] = ask("equal", tmp_path / "left", tmp_path / "right")[0]


@then(parsers.re("they are (?P<what>equal|different)"))
def they_are(world, what):
    assert world["said"] == what, f"they are {world['said']}"


@when("blocks of a megabyte are compared: different in the first byte, different in the last, and equal")
def compared_by_time(world, ask):
    *world["times"], world["equal ones"] = map(int, ask("times")[0].split())


@then("each compare takes the same time, or half as much again at the most")
def the_same_time(world):
    first, last, equal = world["times"]
    assert world["equal ones"] == 201, f"{world['equal ones']} compares say equal, not the 201 of equal blocks"
    assert max(world["times"]) <= 1.5 * min(world["times"]), \
        f"different in the first byte {first} ns, in the last {last} ns, equal {equal} ns"

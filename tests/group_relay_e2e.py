#!/usr/bin/env python3
"""End-to-end test of chat relayed through another member, on this host.

Three members join a room on a local `nat_check serve`. alpha ignores every
direct packet from charlie (NATCHECK_TEST_DROP, a test-only switch), so that
pair has no direct path while bravo reaches both. Then the server is
stopped, and chat between alpha and charlie must still arrive both ways:
through bravo. /who on alpha must say so. Needs internet access (STUN).

    tests/group_relay_e2e.py build/nat_check [older-build]

With an older build (one that cannot relay) as bravo, the server stays up
and alpha and charlie must chat through it instead, acknowledgements
included.
"""
import os
import random
import re
import subprocess
import sys
import tempfile
import time

BIN = os.path.realpath(sys.argv[1])
OLD = os.path.realpath(sys.argv[2]) if len(sys.argv) > 2 else None
TMP = tempfile.mkdtemp()
procs = []


def spawn(name, args, env=None, binary=None):
    out = open(os.path.join(TMP, name + ".out"), "wb")
    p = subprocess.Popen([binary or BIN] + args, stdin=subprocess.PIPE, stdout=out,
                         stderr=subprocess.STDOUT, env={**os.environ, **(env or {})})
    procs.append(p)
    return p, out.name


def say(p, line):
    p.stdin.write((line + "\n").encode())
    p.stdin.flush()


def text(path):
    with open(path, errors="replace") as f:
        return f.read()


def wait(path, pattern, timeout=40):
    end = time.time() + timeout
    while time.time() < end:
        m = re.search(pattern, text(path))
        if m:
            return m
        time.sleep(0.1)
    sys.exit(f"timed out waiting for {pattern!r} in {path}:\n{text(path)}")


def main():
    port = str(random.randint(20000, 40000))
    server = subprocess.Popen([BIN, "serve", "-l", port],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(server)
    time.sleep(0.5)
    common = ["--no-detect", "--no-color", "--punch-time", "5", "-S", "127.0.0.1:" + port]

    a, aout = spawn("alpha", ["group", "-n", "alpha"] + common, {"NATCHECK_TEST_DROP": "charlie"})
    room = wait(aout, r"Room code *: *([0-9A-Z-]+)").group(1)
    b, bout = spawn("bravo", ["group", "-n", "bravo", "--join", room] + common, binary=OLD)
    wait(aout, r"direct link to bravo")
    c, cout = spawn("charlie", ["group", "-n", "charlie", "--join", room] + common)
    wait(bout, r"direct link to charlie")
    wait(aout, r"charlie joined")
    time.sleep(9)  # punch time over, and a round of shared results

    if OLD:
        via = "the server"
    else:
        server.kill()  # from here on only bravo can carry alpha <-> charlie
        via = "bravo"
    say(a, "/who")
    wait(aout, r"charlie +.*no direct path, chat via " + via)
    say(a, "hello charlie via " + via)
    wait(cout, r"alpha: hello charlie via " + via)
    say(c, "hi alpha")
    wait(aout, r"charlie: hi alpha")
    time.sleep(5)  # long enough for six unacknowledged tries
    if re.search(r"did not reach", text(aout) + text(cout)):
        sys.exit("a message was reported as not delivered")
    for p in (a, b, c):
        say(p, "/quit")
    for p in (a, b, c):
        p.wait(15)
    print("relay: alpha and charlie chat through " +
          ("the server (bravo is an older build)" if OLD else "bravo with the server gone"))


try:
    main()
finally:
    for p in procs:
        if p.poll() is None:
            p.kill()

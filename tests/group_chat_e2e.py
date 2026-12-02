#!/usr/bin/env python3
"""End-to-end test of the group chat, on this host.

Starts `nat_check serve` and two group members whose stdin is a terminal
(a pty), so the chat opens after the results. The members exchange a line
each way (UTF-8, and one with a terminal escape that must be stripped), the
host runs /who, the joiner leaves with /quit, and the host must notice and
exit by itself. The host runs with --hide-ip, so its output must contain no
address. Needs internet access (STUN).

    tests/group_chat_e2e.py build/nat_check
"""
import os
import random
import re
import subprocess
import sys
import tempfile
import time

BIN = os.path.realpath(sys.argv[1])
TMP = tempfile.mkdtemp()
procs = []


def spawn(name, args):
    master, slave = os.openpty()
    out = open(os.path.join(TMP, name + ".out"), "wb")
    p = subprocess.Popen([BIN] + args, stdin=slave, stdout=out, stderr=subprocess.STDOUT)
    os.close(slave)
    procs.append(p)
    return p, master, out.name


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
    procs.append(subprocess.Popen([BIN, "serve", "-l", port],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    time.sleep(0.5)
    common = ["--no-detect", "--pings", "5", "--no-color", "-S", "127.0.0.1:" + port]

    host, hin, hout = spawn("host", ["group", "-n", "alpha", "--hide-ip"] + common)
    room = wait(hout, r"Room code *: *([0-9A-Z-]+)").group(1)
    joiner, jin, jout = spawn("joiner", ["group", "-n", "bravo", "--join", room] + common)
    wait(hout, r"\[2/8\]")
    os.write(hin, b"\n")
    wait(hout, r"Type a message")
    wait(jout, r"Type a message")

    os.write(jin, "hello \x1b[31mfrom b\n".encode())
    wait(hout, r"bravo: hello \[31mfrom b")
    os.write(hin, "hi 世界 👋\n".encode())
    wait(jout, r"alpha: hi 世界 👋")
    os.write(hin, b"/who\n")
    wait(hout, r"bravo +in the chat")
    os.write(jin, b"/quit\n")
    wait(hout, r"bravo left the chat")
    wait(hout, r"Everyone else has left")

    for p in (host, joiner):
        p.wait(15)
    out = text(hout)
    if "\x1b[31m" in out:
        sys.exit("a terminal escape from the chat reached the screen")
    if re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", out):
        sys.exit("--hide-ip left an address in the output:\n" + out)
    if host.returncode or joiner.returncode:
        sys.exit(f"exit status host={host.returncode} joiner={joiner.returncode}")
    print("chat: messages delivered both ways, /who, /quit and --hide-ip work")


try:
    main()
finally:
    for p in procs:
        if p.poll() is None:
            p.kill()

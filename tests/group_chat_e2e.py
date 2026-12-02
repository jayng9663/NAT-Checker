#!/usr/bin/env python3
"""End-to-end test of the group chat, on this host.

Starts `nat_check serve` and two group members on terminals (ptys), so they
get the chat screen with its input line. The members exchange a line each
way (UTF-8, and one with a terminal escape that must be stripped), the host
runs /who and /status, the joiner leaves with /quit and the host sees it
leave, then quits with Ctrl-C. The host runs with --hide-ip, so its output
must contain no address. Needs internet access (STUN).

    tests/group_chat_e2e.py build/nat_check
"""
import os
import random
import re
import subprocess
import sys
import tempfile
import threading
import time

BIN = os.path.realpath(sys.argv[1])
TMP = tempfile.mkdtemp()
procs = []


def spawn(name, args):
    master, slave = os.openpty()
    out = open(os.path.join(TMP, name + ".out"), "wb")
    # The program writes to the pty; a thread copies it to a file.
    p = subprocess.Popen([BIN] + args, stdin=slave, stdout=slave, stderr=slave)
    os.close(slave)

    def copy():
        while True:
            try:
                data = os.read(master, 4096)
            except OSError:
                break
            if not data:
                break
            out.write(data)
            out.flush()
    threading.Thread(target=copy, daemon=True).start()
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
    common = ["--no-detect", "--no-color", "-S", "127.0.0.1:" + port]

    host, hin, hout = spawn("host", ["group", "-n", "alpha", "--hide-ip"] + common)
    room = wait(hout, r"Room code *: *([0-9A-Z-]+)").group(1)
    joiner, jin, jout = spawn("joiner", ["group", "-n", "bravo", "--join", room] + common)
    wait(hout, r"bravo joined")
    wait(jout, r"alpha joined")
    wait(hout, r"direct link to bravo")

    os.write(jin, "hello \x1b[31mfrom b\r".encode())
    wait(hout, r"bravo: hello (\[31m)?from b")
    os.write(hin, "hi 世界 👋\r".encode())
    wait(jout, r"alpha: hi 世界 👋")
    wait(hout, r"you: hi 世界 👋")
    os.write(hin, b"/who\r")
    wait(hout, r"bravo +NAT not detected +direct")
    time.sleep(6)  # one round of shared results
    os.write(hin, b"/status\r")
    wait(hout, r"A ↔ B  works")
    if "/status" in text(jout) or "Status" in text(jout):
        sys.exit("/status showed up on the other member")
    os.write(jin, b"/quit\r")
    wait(hout, r"bravo left")
    os.write(hin, b"\x03")  # Ctrl-C
    wait(hout, r"you left")

    for p in (host, joiner):
        p.wait(15)
    out = text(hout)
    out = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", out)  # the screen's cursor movement
    if "\x1b[31m" in text(hout):
        sys.exit("a terminal escape from the chat reached the screen")
    if re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", out):
        sys.exit("--hide-ip left an address in the output:\n" + out)
    if host.returncode not in (0, 3) or joiner.returncode not in (0, 3):
        sys.exit(f"exit status host={host.returncode} joiner={joiner.returncode}")
    print("chat: messages both ways, /who, /status, /quit, Ctrl-C and --hide-ip work")


try:
    main()
finally:
    for p in procs:
        if p.poll() is None:
            p.kill()

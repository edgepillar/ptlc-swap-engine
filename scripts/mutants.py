#!/usr/bin/env python3
"""Run a list of source mutants against the offline tests, one at a time.

Usage: python3 scripts/mutants.py scripts/mutants/<area>.json [<id> ...]
       python3 scripts/mutants.py --all [<part>/<parts>]
       python3 scripts/mutants.py --check

A list holds `stages` and `mutants`, and may hold variables for the tests
in `env`. Each mutant replaces one exact piece
of text, `old`, that occurs exactly once in `file`, with `new`. For each
mutant the script applies the change, runs `cargo test -q --offline` with
each stage's arguments in turn until one fails, restores the file, and
prints one line: the mutant is caught by the first failing stage and its
failing tests, or it SURVIVED every stage. A stage that has FAILED without
a failing test, as on a full disk, tells nothing. A mutant whose text is no
longer unique is SKIPPED. A stage that has not ended after half an hour is
stopped, and the mutant is a TIMEOUT: look at it, a test may wait without a
limit. Given ids, only those mutants run.

With --all, the mutants of every list run, or one part of them: 3/20 takes
the third of every twenty.

A mutant with `left` is one that no test can catch, for the reason that
docs/MUTATION.md gives. At the end the script names each mutant that did
not go as recorded, and fails if there is one: one that no test caught and
that has no `left`, one with `left` that a test caught, and any that
FAILED, was SKIPPED or is a TIMEOUT.

With --check, nothing is changed or built. The script names each mutant of
every list whose text no longer occurs exactly once, and fails if there is
one.

The script refuses to run in a working tree with changes, so that a
restore never overwrites work. Builds go to target/mutants, or to
CARGO_TARGET_DIR when it is set. CARGO_TOOLCHAIN, such as +1.100.0, picks
a rustup toolchain.

A caught mutant shows that a test depends on the line it changed. It is
no evidence that the protocol is secure.
"""

import json
import os
import pathlib
import signal
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
# The seconds a stage may take.
LIMIT = 1800


def failures(output):
    failed = [
        line.strip().removeprefix("test ").removesuffix(" ... FAILED")
        for line in output.splitlines()
        if line.strip().endswith("... FAILED")
    ]
    return failed or [
        line.strip().removeprefix("---- ").removesuffix(" stdout ----")
        for line in output.splitlines()
        if line.strip().startswith("---- ")
    ]


def run(command, env):
    """Run `command`. If it takes too long, stop it with the tests it started."""
    process = subprocess.Popen(
        command,
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    try:
        output, _ = process.communicate(timeout=LIMIT)
        return process.returncode, output
    finally:
        if process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()


def verdict(mutant, stages, env):
    path = ROOT / mutant["file"]
    original = path.read_text()
    count = original.count(mutant["old"])
    if count != 1:
        return f"SKIPPED: the text occurs {count} times"
    path.write_text(original.replace(mutant["old"], mutant["new"]))
    try:
        for stage in stages:
            command = ["cargo"]
            if env.get("CARGO_TOOLCHAIN"):
                command.append(env["CARGO_TOOLCHAIN"])
            command += ["test", "-q", "--offline", *stage.split()]
            status, output = run(command, env)
            if status == 0:
                continue
            if "error[E" in output or "could not compile" in output:
                return "COMPILE ERROR"
            failed = failures(output)
            if not failed:
                print(output[-2000:], flush=True)
                return f"FAILED in `{stage}`, but no test did"
            return f"caught in `{stage}` by {len(failed)}: " + ", ".join(failed[:4])
        return "SURVIVED"
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    finally:
        path.write_text(original)


def as_recorded(mutant, result):
    if result.startswith("caught"):
        return not mutant.get("left")
    return result in ("SURVIVED", "COMPILE ERROR") and bool(mutant.get("left"))


def listings():
    return sorted((ROOT / "scripts" / "mutants").glob("*.json"))


def part_of(text):
    """The number of a part, from 0, and how many there are."""
    part, _, parts = text.partition("/")
    if not (part.isdecimal() and parts.isdecimal() and 1 <= int(part) <= int(parts)):
        sys.exit(f"not a part such as 3/20: {text}")
    return int(part) - 1, int(parts)


def chosen(arguments):
    """The mutants to run, each with its list."""
    if arguments[0] != "--all":
        listing = json.loads(pathlib.Path(arguments[0]).read_text())
        ids = set(arguments[1:])
        unknown = ids - {mutant["id"].split()[0] for mutant in listing["mutants"]}
        if unknown:
            sys.exit("not on the list: " + ", ".join(sorted(unknown)))
        return [
            (listing, mutant)
            for mutant in listing["mutants"]
            if not ids or mutant["id"].split()[0] in ids
        ]
    if len(arguments) > 2:
        sys.exit(__doc__)
    part, parts = part_of(arguments[1] if len(arguments) == 2 else "1/1")
    lists = [json.loads(path.read_text()) for path in listings()]
    every = [(listing, mutant) for listing in lists for mutant in listing["mutants"]]
    return every[part::parts]


def check():
    total = left = stale = 0
    for listing in listings():
        for mutant in json.loads(listing.read_text())["mutants"]:
            total += 1
            left += bool(mutant.get("left"))
            count = (ROOT / mutant["file"]).read_text().count(mutant["old"])
            if count != 1:
                stale += 1
                print(f"{listing.name}: {mutant['id']}: the text occurs {count} times")
    print(f"{total} mutants, {left} of them left, {stale} no longer apply")
    return stale == 0 and total > 0


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    if sys.argv[1:] == ["--check"]:
        sys.exit(0 if check() else 1)
    mutants = chosen(sys.argv[1:])
    status = subprocess.run(
        ["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True, check=True
    )
    if status.stdout.strip():
        sys.exit("the working tree has changes: commit or stash them first")
    # A run that is stopped restores the file and ends its tests too.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))
    env = dict(os.environ)
    env.setdefault("CARGO_TARGET_DIR", str(ROOT / "target" / "mutants"))
    survived, others = 0, []
    for listing, mutant in mutants:
        started = time.time()
        result = verdict(mutant, listing["stages"], {**listing.get("env", {}), **env})
        survived += result == "SURVIVED"
        line = f"{mutant['id']}: {result}"
        print(f"{line} ({time.time() - started:.0f} s)", flush=True)
        if not as_recorded(mutant, result):
            others.append(line)
    if others:
        print("\nNot as recorded:\n" + "\n".join(others) + "\n")
    print(f"{len(mutants)} mutants, {len(others)} not as recorded, {survived} survived", flush=True)
    sys.exit(1 if others else 0)


if __name__ == "__main__":
    main()

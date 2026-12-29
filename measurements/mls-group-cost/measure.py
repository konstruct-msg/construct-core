#!/usr/bin/env python3
"""Task 340: builds the stand and runs its cases, one process each, into results/<name>.jsonl.

    measure.py build
    measure.py time|alloc
    measure.py alone                     timing with nothing beside it, the cases that decide

Timing runs three processes at a time and every case twice; `report.py` shows how far the two are
apart. Large groups are prepared in threads, so a neighbour can slow a timing down: `alone` is the
check on that. Allocation counts and sizes do not depend on load.
"""
import os, subprocess, sys
from concurrent.futures import ThreadPoolExecutor, as_completed

HERE = os.path.dirname(os.path.abspath(__file__))
LEAVES = (10, 50, 200, 600)
STORES = ("1 50 0", "10 50 0", "50 50 0", "1 50 100", "50 50 100", "10 200 0", "50 10 0")


def target(name, alloc):
    return os.path.join(HERE, "target", name + ("-alloc" if alloc else ""))


def build():
    jobs = []
    for name in ("core", "next"):
        for alloc in (False, True):
            env = dict(os.environ, CARGO_TARGET_DIR=target(name, alloc))
            cmd = ["cargo", "build", "--release", "--locked", "-j", "4"] + (["--features", "count-alloc"] if alloc else [])
            jobs.append(subprocess.Popen(cmd, cwd=os.path.join(HERE, name), env=env))
    if any([j.wait() for j in jobs]):
        sys.exit("build failed")


def cases():
    for leaves in LEAVES:
        yield "core", None, f"ops {leaves} cold"
        for suite in ("classical", "hybrid"):
            for tree in ("cold", "warm"):
                yield "next", suite, f"ops {leaves} {tree}"
    for store in STORES:
        yield "core", None, "store " + store
        yield "next", "classical", "store " + store
        yield "next", "hybrid", "store " + store


def run(case, alloc):
    name, suite, args = case
    binary = os.path.join(target(name, alloc), "release", "mls-cost-" + name)
    env = dict(os.environ, **({"SUITE": suite} if suite else {}))
    return subprocess.run([binary, *args.split()], env=env, check=True, capture_output=True, text=True).stdout


def main():
    what = sys.argv[1]
    if what == "build":
        return build()
    alloc = what == "alloc"
    todo = list(cases())
    if what == "alone":
        todo = [c for c in todo if c[2] in ("ops 50 cold", "ops 200 cold", "ops 600 cold")]
    elif what == "time":
        todo *= 2
    os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
    todo.sort(key=lambda c: -int(c[2].split()[1]))  # the long ones first
    with ThreadPoolExecutor(1 if what == "alone" else 3) as pool, open(os.path.join(HERE, "results", what + ".jsonl"), "w") as f:
        for done in as_completed([pool.submit(run, c, alloc) for c in todo]):
            f.write(done.result())
            f.flush()
    print(len(todo), "cases")


main()

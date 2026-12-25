#!/usr/bin/env python3
"""release_from_mac.py — publish a core release when GitHub has no Mac to build its Apple half.

A release waits for one macOS job, and a job no machine picks up in 15 minutes is cancelled
(actions/runner-images#15291). 0.117.1 took three attempts and 0.120.0 took eight, over two hours,
with everything else green. This builds that one half here and publishes the release CI could not.

  check     [--commit SHA]   may this commit be released from here? Changes nothing.
  rehearse                   build and pack the Apple half of HEAD. Never publishes.
  publish   [--commit SHA]   build, pack, publish `v<stamp>`. Default: the tip of origin/main.
  self-test

What it does not replace: CI's tests and CI's Android build of the same commit must have passed, and
the Android libraries published are CI's own. It refuses when the Mac job failed rather than never
ran, when it is running, and when the release exists. The rolling `latest` stays CI's.

What it builds in: a new directory in /private/tmp with its own worktree of the commit, cargo home and
target, all removed afterwards. Nothing uncommitted here, and no local cargo setting, can get in; and
the paths a build leaves in a library (OpenSSL writes down its flags and its install directory) do
not carry the owner's name into a public release. A file that has the home path anyway stops it.
"""

import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = "konstruct-msg/construct-core"
TESTS = "Lint + Tests (Linux)"
ANDROID = "Android Cross-compile + Kotlin bindings"
MAC = "iOS Cross-compile + Swift bindings"


class Refused(Exception):
    pass


# ── Decisions ───────────────────────────────────────────────────────────────────────────────────

def why_not(on_main, jobs, published):
    """Why this commit may not be released from here, or None. `jobs`: name → (status, conclusion)
    in the last CI run of its push to main."""
    if not on_main:
        return "the commit is not on origin/main"
    if published:
        return "it is published already"
    if jobs.get(MAC) == ("completed", "skipped"):
        return "CI built nothing: this version is published already. What the apps must get has a version of its own"
    for name in (TESTS, ANDROID):
        if jobs.get(name) != ("completed", "success"):
            return f"CI's «{name}» has not passed: {jobs.get(name)}"
    if MAC not in jobs:
        return f"CI has no job «{MAC}»: was it renamed in ci.yml?"
    status, conclusion = jobs[MAC]
    if status == "queued" or (status, conclusion) == ("completed", "cancelled"):
        return None
    if status == "completed" and conclusion == "success":
        return "CI has built the Apple half itself and publishes it"
    if status == "completed":
        return f"the Mac job ran and ended with «{conclusion}»: that is the build, not a missing machine"
    return f"a Mac has taken the job ({status}): let it finish"


def home_path_in(data, home):
    """The first string of `data` that has `home` in it, or None."""
    at = data.find(home.encode())
    return None if at < 0 else data[at:at + 160].split(b"\0")[0].decode(errors="replace")


def pack(directory):
    """`directory` as CI's `tar -czf <name> <directory>/`, without this machine's user in the
    headers, and the same bytes for the same files."""
    def clean(info):
        info.uid = info.gid = info.mtime = 0
        info.uname = info.gname = ""
        return info
    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz, tarfile.open(fileobj=gz, mode="w") as tar:
        tar.add(directory, arcname=directory.name, filter=clean)
    return raw.getvalue()


# ── The outside ─────────────────────────────────────────────────────────────────────────────────

def run(*args, cwd=ROOT, env=None):
    done = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True)
    if done.returncode:
        raise Refused(f"{' '.join(map(str, args[:4]))} failed:\n{(done.stdout + done.stderr)[-3000:]}")
    return done.stdout.strip()


def succeeds(*args):
    return subprocess.run(args, cwd=ROOT, capture_output=True).returncode == 0


def stamp_of(commit):
    manifest = run("git", "show", f"{commit}:Cargo.toml")
    return f"{re.search(r'^version = \"(.+?)\"', manifest, re.M).group(1)}+{commit[:12]}"


def is_published(tag):
    # Asked as a list: `gh release view` answers "not found" to a network failure as well.
    tags = run("gh", "api", f"repos/{REPO}/releases?per_page=100", "--jq", ".[].tag_name")
    return tag in tags.split("\n")


def ci_run(commit):
    found = json.loads(run("gh", "run", "list", "-R", REPO, "--workflow", "ci.yml", "--commit", commit,
                           "--branch", "main", "--event", "push", "--limit", "1", "--json", "databaseId"))
    if not found:
        raise Refused(f"no CI run for the push of {commit[:12]} to main")
    run_id = str(found[0]["databaseId"])
    jobs = json.loads(run("gh", "run", "view", run_id, "-R", REPO, "--json", "jobs"))["jobs"]
    return run_id, {j["name"]: (j["status"], j["conclusion"]) for j in jobs}


def may_release(commit):
    """The CI run of `commit`; raises when it may not be released from here."""
    run_id, jobs = ci_run(commit)
    reason = why_not(succeeds("git", "merge-base", "--is-ancestor", commit, "origin/main"), jobs,
                     is_published(f"v{stamp_of(commit)}"))
    if reason:
        raise Refused(f"{commit[:12]}: {reason}")
    return run_id


# ── Building ────────────────────────────────────────────────────────────────────────────────────

def build_env(work):
    tree = work / "construct-core"
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("CARGO_", "GITHUB_", "RUSTFLAGS", "RUSTC_", "CFLAGS"))}
    env["CARGO_HOME"] = str(work / "cargo")
    env["CARGO_TARGET_DIR"] = str(work / "target")
    workflow = (tree / ".github/workflows/ci.yml").read_text()
    env["UNIFFI_VERSION"] = re.search(r'UNIFFI_VERSION: "(.+?)"', workflow).group(1)
    # With the `rust-src` component installed, rustc names the standard library's files by their place
    # in ~/.rustup; without it, as on CI, by this one.
    sysroot = run("rustc", "--print", "sysroot", cwd=tree, env=env)
    commit = re.search(r"^commit-hash: (\w+)$", run("rustc", "-vV", cwd=tree, env=env), re.M).group(1)
    env["RUSTFLAGS"] = f"--remap-path-prefix={sysroot}/lib/rustlib/src/rust=/rustc/{commit}"
    return env


def build(commit, release):
    """The Apple half of `commit` into `release`/{apple,host,ios}."""
    with tempfile.TemporaryDirectory(prefix="construct-core-release-", dir="/private/tmp") as tmp:
        work = Path(tmp)
        tree = work / "construct-core"
        run("git", "worktree", "add", "--detach", str(tree), commit)
        try:
            script = tree / ".github/scripts/apple-half.sh"
            if not script.exists():
                raise Refused(f"{commit[:12]} is older than apple-half.sh")
            env = build_env(work)
            run("bash", ".github/scripts/ensure-uniffi-bindgen.sh", cwd=tree, env=env)
            for mode, out in (("libs", "apple"), ("host", "host"), ("bindings", "ios")):
                print(f"building: {mode}", flush=True)
                print(run("bash", str(script), mode, str(release / out), cwd=tree, env=env), flush=True)
                for file in sorted(p for p in (release / out).rglob("*") if p.is_file()):
                    if found := home_path_in(file.read_bytes(), str(Path.home())):
                        raise Refused(f"{file.relative_to(release)} has your home path in it: {found}")
        finally:
            run("git", "worktree", "remove", "--force", str(tree))


def write_archives(release, names):
    out = []
    for name, directory in names:
        file = release / name
        file.write_bytes(pack(release / directory))
        out.append(file)
        print(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {name}  {file.stat().st_size >> 20} MB")
    return out


def notes(commit, run_id, files):
    sums = "\n".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}" for f in files)
    return f"""Built from commit [`{commit[:7]}`](https://github.com/{REPO}/commit/{commit}).

**The Apple half was built on a developer's Mac, not by CI** (`scripts/release_from_mac.py`): GitHub had
no macOS machine for it. That is `construct-core-apple.tar.gz`, `construct-core-ios-bindings.tar.gz` and
`host/darwin-aarch64` in the Android archive. The Android libraries, the Kotlin bindings and the tests are
CI's: [run {run_id}](https://github.com/{REPO}/actions/runs/{run_id}).

```
{sums}
```
"""


# ── Commands ────────────────────────────────────────────────────────────────────────────────────

def cmd_rehearse():
    commit = run("git", "rev-parse", "HEAD")
    with tempfile.TemporaryDirectory() as tmp:
        release = Path(tmp)
        build(commit, release)
        write_archives(release, [("construct-core-apple.tar.gz", "apple"), ("construct-core-ios-bindings.tar.gz", "ios")])
    print(f"rehearsed {stamp_of(commit)}: nothing is published")


def cmd_publish(commit):
    run_id = may_release(commit)
    stamp = stamp_of(commit)
    tag = f"v{stamp}"
    with tempfile.TemporaryDirectory() as tmp:
        release = Path(tmp)
        android = release / "android"
        run("gh", "run", "download", run_id, "-R", REPO, "-n", f"android-{commit}", "-D", str(android))
        for lib in android.rglob("libconstruct_core.so"):
            if f"CONSTRUCT_CORE_VERSION={stamp}\0".encode() not in lib.read_bytes():
                raise Refused(f"CI's {lib.relative_to(release)} is not {stamp}")
        build(commit, release)
        (release / "host/darwin-aarch64").rename(android / "host/darwin-aarch64")
        files = write_archives(release, [("construct-core-ios-bindings.tar.gz", "ios"),
                                         ("construct-core-android.tar.gz", "android"),
                                         ("construct-core-apple.tar.gz", "apple")])
        text = release / "notes.md"
        text.write_text(notes(commit, run_id, files))
        may_release(commit)  # ten minutes have passed: a Mac may have been found
        # A draft first: nobody fetches a release with half its files, and CI sees the tag taken.
        run("gh", "release", "create", tag, "-R", REPO, "--draft", "--prerelease", "--latest=false",
            "--target", commit, "--title", tag, "--notes-file", str(text), *map(str, files))
        run("gh", "release", "edit", tag, "-R", REPO, "--draft=false")
    print(f"published https://github.com/{REPO}/releases/tag/{tag.replace('+', '%2B')}")


def self_test():
    ok = ("completed", "success")
    base = {TESTS: ok, ANDROID: ok, MAC: ("completed", "cancelled")}
    def case(allowed, on_main=True, published=False, **jobs):
        names = {"tests": TESTS, "android": ANDROID, "mac": MAC}
        state = {**base, **{names[k]: v for k, v in jobs.items()}}
        reason = why_not(on_main, {k: v for k, v in state.items() if v}, published)
        assert (reason is None) == allowed, (jobs, on_main, published, reason)
    case(True)
    case(True, mac=("queued", ""))
    case(False, on_main=False)
    case(False, published=True)
    case(False, tests=("completed", "failure"))
    case(False, tests=("in_progress", ""))
    case(False, android=("completed", "failure"))
    case(False, android=None)
    case(False, mac=("in_progress", ""))
    case(False, mac=ok)
    case(False, mac=("completed", "failure"))
    case(False, mac=("completed", "timed_out"))
    case(False, mac=None)
    skipped = ("completed", "skipped")
    assert "version" in why_not(True, {**base, ANDROID: skipped, MAC: skipped}, False)

    assert home_path_in(b"..\0/Users/someone/.cargo\0/x", "/Users/someone") == "/Users/someone/.cargo"
    assert home_path_in(b"/private/tmp/.cargo", "/Users/someone") is None

    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "ios").mkdir()
        (Path(tmp) / "ios/a.txt").write_text("a")
        data = pack(Path(tmp) / "ios")
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            assert tar.getnames() == ["ios", "ios/a.txt"]
            assert {(m.uname, m.gname, m.uid) for m in tar} == {("", "", 0)}
        os.utime(Path(tmp) / "ios/a.txt", (1, 1))
        assert pack(Path(tmp) / "ios") == data

    # The names above are ci.yml's: a job renamed there would make every release refused.
    names = set(re.findall(r"^    name: (.+)$", (ROOT / ".github/workflows/ci.yml").read_text(), re.M))
    assert {TESTS, ANDROID, MAC} <= names, names
    print("release_from_mac self-test: ok")


def main(argv):
    command, rest = (argv[0] if argv else ""), argv[1:]
    if command == "self-test" and not rest:
        return self_test()
    if command == "rehearse" and not rest:
        return cmd_rehearse()
    if command in ("check", "publish") and (not rest or (len(rest) == 2 and rest[0] == "--commit")):
        run("git", "fetch", "--quiet", "origin", "main")
        commit = run("git", "rev-parse", "--verify", f"{rest[1] if rest else 'origin/main'}^{{commit}}")
        if command == "publish":
            return cmd_publish(commit)
        may_release(commit)
        return print(f"{stamp_of(commit)} may be released from here")
    sys.exit(__doc__)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Refused as refused:
        sys.exit(f"release_from_mac: {refused}")

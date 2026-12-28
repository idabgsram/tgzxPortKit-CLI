#!/usr/bin/env python3
"""Semantic versions from commit messages (used by .github/workflows/release.yml).

release.py plan [NOTES]   prints version=X.Y.Z and release=true|false, writes the notes
release.py set VERSION    puts VERSION into Cargo.toml and Cargo.lock

Since the last tag v*: "feat: ..." raises the minor version, "fix: ..." and "perf: ..."
the patch version, "feat!: ..." or a "BREAKING CHANGE:" line the major version (the minor
one before 1.0). Other commits alone make no release.
"""
import re, subprocess, sys

GROUPS = [("Breaking changes", None), ("New", "feat"), ("Fixed", "fix"), ("Faster", "perf")]


def git(*a):
    return subprocess.run(["git", *a], check=True, capture_output=True, text=True, encoding="utf-8").stdout


def current():
    return re.search(r'^version = "(.+?)"', open("Cargo.toml", encoding="utf-8").read(), re.M).group(1)


def parse(log):
    """[(type, scope, breaking, subject, short hash)] of `git log --format=%h%x1f%s%x1f%b%x1e`."""
    out = []
    for c in filter(None, (x.strip("\n") for x in log.split("\x1e"))):
        h, subject, body = c.split("\x1f")
        m = re.match(r"(\w+)(?:\(([^)]*)\))?(!)?: (.+)", subject)
        if m:
            brk = bool(m[3]) or re.search(r"^BREAKING[ -]CHANGE:", body, re.M) is not None
            out.append((m[1], m[2], brk, m[4], h))
    return out


def bump(version, commits):
    """The next version, or None when nothing calls for a release."""
    major, minor, patch = map(int, version.split("."))
    kinds = {c[0] for c in commits}
    if any(c[2] for c in commits):
        return f"{major + 1}.0.0" if major else f"0.{minor + 1}.0"
    if "feat" in kinds:
        return f"{major}.{minor + 1}.0"
    if kinds & {"fix", "perf"}:
        return f"{major}.{minor}.{patch + 1}"
    return None


def notes(commits):
    v = []
    for title, kind in GROUPS:
        sel = [c for c in commits if (c[2] if kind is None else c[0] == kind and not c[2])]
        if sel:
            v.append(f"## {title}\n")
            v += [f"- {('**' + s + ':** ') if s else ''}{subject} ({h})" for _, s, _, subject, h in sel]
            v.append("")
    return "\n".join(v)


def plan(path):
    tags = git("tag", "--list", "v[0-9]*", "--merged", "HEAD", "--sort=-v:refname").split()
    span = [f"{tags[0]}..HEAD"] if tags else ["HEAD"]
    commits = parse(git("log", "--format=%h%x1f%s%x1f%b%x1e", *span))
    new = bump(tags[0][1:], commits) if tags else current()
    print(f"version={new or tags[0][1:]}")
    print(f"release={'true' if new else 'false'}")
    if path:
        open(path, "w", encoding="utf-8").write(notes(commits) if tags else "First release.\n")


def set_version(v):
    old = current()
    s = open("Cargo.toml", encoding="utf-8").read()
    open("Cargo.toml", "w", encoding="utf-8", newline="\n").write(s.replace(f'version = "{old}"', f'version = "{v}"', 1))
    s = open("Cargo.lock", encoding="utf-8").read()
    s = re.sub(rf'(name = "tgzx-[\w-]+"\nversion = )"{re.escape(old)}"', rf'\1"{v}"', s)
    open("Cargo.lock", "w", encoding="utf-8", newline="\n").write(s)


def test():
    c = lambda s, b="": parse(f"abc\x1f{s}\x1f{b}\x1e")
    assert bump("0.1.0", c("feat(fs): x")) == "0.2.0"
    assert bump("0.1.4", c("fix: x") + c("docs: y")) == "0.1.5"
    assert bump("0.1.4", c("perf: x")) == "0.1.5"
    assert bump("0.3.1", c("feat!: x")) == "0.4.0"
    assert bump("1.3.1", c("fix: x", "text\n\nBREAKING CHANGE: y")) == "2.0.0"
    assert bump("1.3.1", c("docs: x") + c("not a conventional subject")) is None
    assert "- **fs:** x (abc)" in notes(c("feat(fs): x"))
    print("ok")


if __name__ == "__main__":
    cmd, *rest = sys.argv[1:]
    {"plan": lambda: plan(rest[0] if rest else None), "set": lambda: set_version(rest[0]), "test": test}[cmd]()

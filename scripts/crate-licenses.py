#!/usr/bin/env python3
"""Prints the license texts of the crates a tgzx build contains (for the release zips)."""
import json, pathlib, subprocess, sys

target = sys.argv[1]
meta = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", target]))
pkgs = {p["id"]: p for p in meta["packages"]}
deps = {n["id"]: [d["pkg"] for d in n["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
        for n in meta["resolve"]["nodes"]}
todo = [i for i, p in pkgs.items() if p["name"] == "tgzx-cli"]
seen = set()
while todo:
    i = todo.pop()
    if i not in seen:
        seen.add(i)
        todo += deps[i]

sys.stdout.reconfigure(encoding="utf-8", newline="\n")
print("tgzx is built with the Rust crates below. Where a crate offers a choice of licenses,\n"
      "it is used under MIT, or else Apache-2.0.\n")
texts = {}
for p in sorted((pkgs[i] for i in seen if pkgs[i]["source"]), key=lambda p: (p["name"], p["version"])):
    d = pathlib.Path(p["manifest_path"]).parent
    files = [f for f in sorted(d.iterdir()) if f.is_file()
             and f.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE", "COPYRIGHT"))]
    # a crate with a choice of licenses is used under MIT, else Apache-2.0: that text is enough
    if " AND " not in p["license"]:
        for want in ("MIT", "APACHE"):
            if want in p["license"].upper() and any(want in f.name.upper() for f in files):
                files = [f for f in files if want in f.name.upper()]
                break
    for f in files:
        texts.setdefault(f.read_text(encoding="utf-8", errors="replace").strip(), []).append(f"{p['name']} {p['version']}")
    if not files:
        texts.setdefault(f"License: {p['license']}\n{p['repository'] or ''}".strip(), []).append(f"{p['name']} {p['version']}")
for text, names in texts.items():
    print("=" * 80 + "\n" + ", ".join(dict.fromkeys(names)) + "\n" + "=" * 80 + "\n\n" + text + "\n")

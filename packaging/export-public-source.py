#!/usr/bin/env python3
"""Allowlisted source export. Never publish local evidence, data, or credentials."""
import argparse
import hashlib
import json
import pathlib
import shutil

DIRECTORIES=("cmd","internal","dev","packaging","scripts","web/src","web/public","web/tests")
TOP_FILES=("go.mod","go.sum","dev.sh","install.sh",".gitignore")
TELEMETRY_WORKER_FILES = (
    ".gitignore", "package.json", "package-lock.json", "schema.sql",
    "src/index.ts", "src/dashboard.ts", "src/network.ts", "src/stats.ts",
    "test/worker.test.mjs", "tsconfig.json", "wrangler.toml",
)
SKIP={".DS_Store","__pycache__","node_modules","dist",".vite",".vite-temp"}


def export(root,target):
    if target.exists()or target.is_symlink():raise ValueError("publication stage already exists")
    target.mkdir(mode=0o755)
    files=[]
    for name in TOP_FILES:files.append(root/name)
    files.extend(p for p in(root/"web").iterdir()if p.is_file()and not p.name.startswith("."))
    for name in DIRECTORIES:
        base=root/name
        if base.exists():files.extend(p for p in base.rglob("*")if p.is_file()and not SKIP.intersection(p.relative_to(root).parts))
    worker = root / "telemetry-worker"
    if worker.exists():
        if not worker.is_dir() or worker.is_symlink():
            raise ValueError("invalid telemetry Worker source directory")
        files.extend(worker / name for name in TELEMETRY_WORKER_FILES)
    manifest={}
    for p in sorted(set(files)):
        rel=p.relative_to(root)
        if p.is_symlink():raise ValueError("linked public source: "+str(rel))
        if p.suffix in {".db",".sqlite",".sqlite3",".log",".key",".p12",".pfx",".pyc"}:raise ValueError("private or generated input in public source: "+str(rel))
        out=target/rel;out.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,out)
        manifest[str(rel)]={"sha256":hashlib.sha256(out.read_bytes()).hexdigest(),"bytes":out.stat().st_size}
    (target/"README.md").write_bytes((root/"packaging/public-README.md").read_bytes())
    (target/"LICENSE").write_bytes((root/"packaging/public-LICENSE.txt").read_bytes())
    (target/"THIRD_PARTY_NOTICES.txt").write_bytes((root/"packaging/THIRD_PARTY_NOTICES.txt").read_bytes())
    return manifest


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("source",type=pathlib.Path);p.add_argument("destination",type=pathlib.Path);p.add_argument("--manifest",type=pathlib.Path,required=True);a=p.parse_args()
    manifest=export(a.source.resolve(),a.destination.resolve());a.manifest.write_text(json.dumps(manifest,indent=2));print("public source files:",len(manifest))

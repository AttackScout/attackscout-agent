#!/usr/bin/env python3
"""Builds the PyPI wheels of the package "attackscout": one wheel per platform,
each carrying the Go binary (the method of ruff or go-task). Nothing is uploaded.

    python scripts/build_wheels.py --version 0.3.0              # all platforms
    python scripts/build_wheels.py --version 0.3.0 --targets windows/amd64
    python scripts/build_wheels.py --version 0.3.0 --binary-dir DIR   # use DIR/<goos>_<goarch>/attackscout-agent[.exe]

Wheels are written to packaging/pypi/dist. Requires Go and the "build" package.
"""
import argparse
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "packaging", "pypi")
BIN = os.path.join(PKG, "src", "attackscout", "bin")
MODULE = "github.com/attackscout/attackscout-agent"

# goos/goarch -> wheel platform tag. The binary is static (CGO off): it runs on
# glibc and musl, hence both manylinux and musllinux tags.
TARGETS = {
    "linux/amd64": "manylinux_2_17_x86_64.manylinux2014_x86_64.musllinux_1_1_x86_64",
    "linux/arm64": "manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64",
    "darwin/amd64": "macosx_10_9_x86_64",
    "darwin/arm64": "macosx_11_0_arm64",
    "windows/amd64": "win_amd64",
    "windows/arm64": "win_arm64",
}


def run(cmd, **kw):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, **kw)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True, help="x.y.z (a leading v is removed)")
    ap.add_argument("--targets", default=",".join(TARGETS), help="comma-separated goos/goarch")
    ap.add_argument("--binary-dir", help="use prebuilt binaries instead of go build")
    ap.add_argument("--no-isolation", action="store_true", help="python -m build --no-isolation")
    args = ap.parse_args()
    version = args.version.lstrip("v")
    dist = os.path.join(PKG, "dist")
    os.makedirs(dist, exist_ok=True)

    for target in args.targets.split(","):
        if target not in TARGETS:
            sys.exit("unknown target %s (known: %s)" % (target, ", ".join(TARGETS)))
        goos, goarch = target.split("/")
        exe = "attackscout-agent.exe" if goos == "windows" else "attackscout-agent"
        shutil.rmtree(BIN, ignore_errors=True)
        os.makedirs(BIN)
        out = os.path.join(BIN, exe)
        if args.binary_dir:
            shutil.copy(os.path.join(args.binary_dir, "%s_%s" % (goos, goarch), exe), out)
        else:
            env = dict(os.environ, CGO_ENABLED="0", GOOS=goos, GOARCH=goarch)
            run(["go", "build", "-trimpath", "-ldflags",
                 "-s -w -X %s/internal/cli.Version=%s" % (MODULE, version), "-o", out, "."],
                cwd=ROOT, env=env)
        os.chmod(out, 0o755)
        env = dict(os.environ, ATTACKSCOUT_VERSION=version, ATTACKSCOUT_PLAT=TARGETS[target])
        cmd = [sys.executable, "-m", "build", "--wheel", "--outdir", dist]
        if args.no_isolation:
            cmd.append("--no-isolation")
        run(cmd + [PKG], env=env)
        for d in ("build",):
            shutil.rmtree(os.path.join(PKG, d), ignore_errors=True)
        shutil.rmtree(os.path.join(PKG, "src", "attackscout.egg-info"), ignore_errors=True)
    shutil.rmtree(BIN, ignore_errors=True)
    print("wheels:", ", ".join(sorted(f for f in os.listdir(dist) if f.endswith(".whl"))))


if __name__ == "__main__":
    main()

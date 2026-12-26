"""Copy reviewed source modules to a local, Python-backed review engine."""
from __future__ import annotations

import argparse
from pathlib import Path, PurePosixPath
import shlex
import shutil
import sys


def reviewed_sources(root: Path) -> list:
    allowlist = root / "packaging/release/source-paths.txt"
    names = allowlist.read_text(encoding="utf-8").splitlines()
    result = []
    for name in names:
        if not name.startswith("wirescope/"):
            continue
        key = PurePosixPath(name)
        if key.is_absolute() or key.as_posix() != name or ".." in key.parts:
            raise ValueError("invalid reviewed engine path")
        if key.suffix != ".py" and name != "wirescope/data/public_suffix_list.dat":
            continue
        item = root / name
        if not item.is_file() or any((root.joinpath(*key.parts[:i])).is_symlink()
                                      for i in range(1, len(key.parts) + 1)):
            raise ValueError("reviewed engine file missing or linked")
        result.append(key)
    needed = {PurePosixPath("wirescope/__init__.py"), PurePosixPath("wirescope/cli.py"),
              PurePosixPath("wirescope/data/public_suffix_list.dat")}
    if not needed.issubset(result):
        raise ValueError("reviewed source must include the complete entry and bundled PSL")
    return result


def prepare(root: Path, destination: Path, interpreter: Path) -> None:
    # Never overwrite an old candidate; the entire destination must be new.
    root = root.resolve(strict=True)
    interpreter = interpreter.resolve(strict=True)
    helper_sources = [root / "script/review_engine.py", root / "script/review_har.py", root / "script/review_compare.py"]
    for helper in helper_sources:
        if not helper.is_file() or helper.is_symlink():
            raise ValueError("review engine helper missing or linked")
    if "\n" in str(interpreter) or "\r" in str(interpreter) or not interpreter.is_file():
        raise ValueError("invalid local Python path")
    sources = reviewed_sources(root)
    destination.mkdir(parents=False, mode=0o700, exist_ok=False)
    for key in sources:
        target = destination / str(key)
        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        shutil.copyfile(root / str(key), target)
    for helper in helper_sources:
        shutil.copyfile(helper, destination / helper.name)
    launcher = destination / "wirescope-engine"
    launcher.write_text(
        '#!/bin/sh\nset -eu\n'
        'engine_dir="$(CDPATH= cd -- "${0%/*}" && pwd -P)"\n'
        f'exec {shlex.quote(str(interpreter))} -B -I -S "$engine_dir/review_engine.py" "$@"\n',
        encoding="utf-8")
    launcher.chmod(0o700)
    (destination / "REVIEW-ONLY.txt").write_text(
        "Local source engine; requires this Mac's existing Python. "
        "Invented demos and explicitly selected local HAR review/comparison only; not a frozen/distributable engine.\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    prepare(Path(__file__).resolve().parents[1], args.destination, Path(sys.executable))

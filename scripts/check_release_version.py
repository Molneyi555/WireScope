"""Cross-check candidate metadata locally; do not publish or build."""

import ast
import json
from pathlib import Path
import re


def check(root: Path) -> None:
    meta = json.loads((root / "packaging/release/version.json").read_text())
    version = meta["python"]
    apple = meta["apple_marketing"]
    build = meta["apple_build"]
    if version != f"{apple}rc{build}" or meta["channel"] != "rc":
        raise ValueError("RC metadata does not match the Apple version mapping")
    pkg = ast.parse((root / "wirescope/__init__.py").read_text())
    assigned = [
        ast.literal_eval(node.value)
        for node in pkg.body
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == "__version__"
    ]
    mac = (root / "script/build_and_run.sh").read_text()
    ios = (root / "iosapp/WireScopeIOS.xcodeproj/project.pbxproj").read_text()
    if assigned != [version] or f"### {version} ·" not in (root / "CHANGELOG.md").read_text():
        raise ValueError("Package or changelog version mismatch")
    for key, value in (("CFBundleShortVersionString", apple), ("CFBundleVersion", build)):
        if not re.search(rf"<key>{key}</key>\s*<string>{re.escape(value)}</string>", mac):
            raise ValueError(f"macOS version mismatch: {key}")
    for key, value in (("MARKETING_VERSION", apple), ("CURRENT_PROJECT_VERSION", build)):
        if set(re.findall(rf'"{key}" = "([^"]+)"', ios)) != {value}:
            raise ValueError(f"iOS version mismatch: {key}")


if __name__ == "__main__":
    check(Path(__file__).resolve().parents[1])
    print("Release version metadata matches across Python, Apple targets and internal changelog.")

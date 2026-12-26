"""Full native engine entry, including explicitly selected offline HAR review."""
from __future__ import annotations

from pathlib import Path
import sys


def main() -> int:
    source_checkout = not getattr(sys, "frozen", False)
    if source_checkout:
        # PyInstaller supplies its own bundled imports. The source entry must
        # also work with isolated Python and an unrelated current directory.
        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root))

    # Route only the two exact selected-file commands to the shared restricted
    # entry. Its allowlist must validate every argument, including invalid
    # arity; its subprocess/socket audit guard is never installed on ordinary
    # CLI invocations. Do not retry failed reviews through the normal CLI.
    if sys.argv[1:2] in (["review-har"], ["review-compare"]):
        if source_checkout:
            sys.path.insert(0, str(root / "script"))
        from review_engine import main as review_main
        return review_main()

    # The full engine retains the existing command set and exit behaviour.
    from wirescope.cli import run
    run()
    return 0


if __name__ == "__main__":
    sys.exit(main())

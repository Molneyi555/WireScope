"""Optional, local-only usability exercise for a trusted WireScope source checkout."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __package__ in (None, ""):
    sys.path.insert(0, str(ROOT))

from wirescope.demo import DEMO_SNAPSHOT_VERSION, write_demo  # noqa: E402 (support trusted checkout invocation)


# These answers describe demo snapshot v1, not diagnostics for real traffic.
TASKS = (
    ("request_count", "8",
     ("How many requests does this report show?", "Сколько запросов в отчёте?"),
     ("Try Overview.", "Посмотри в Overview.")),
    ("longest_ms", "1480",
     ("What is the longest request duration in milliseconds?", "Сколько миллисекунд длился самый долгий запрос?"),
     ("Compare the durations in Requests or Waterfall.", "Сравни длительности в Requests или Waterfall.")),
    ("error_evidence", "2",
     ("What did the error row establish? 1 = DNS failed, 2 = HTTP response 503, 3 = TCP failed.",
      "Что показала строка ошибки? 1 = сбой DNS, 2 = HTTP-ответ 503, 3 = сбой TCP."),
     ("Inspect the response status in Requests, not just its colour.",
      "В Requests проверь статус ответа, а не только цвет строки.")),
)


def run(directory: Path, language: str, read=input, tell=print) -> int:
    index = ("en", "ru").index(language)

    def msg(en, ru):
        tell((en, ru)[index])

    if DEMO_SNAPSHOT_VERSION != 1:
        msg("Exercise needs review for this demo version.", "Для новой версии демо нужно проверить задания.")
        return 2
    try:
        directory.mkdir(mode=0o700, exist_ok=False)
    except OSError:
        msg("Choose a NEW directory under an existing folder.", "Укажи НОВУЮ папку внутри существующего каталога.")
        return 2
    report = directory / "report.html"
    write_demo(str(report))
    msg("Open this local report yourself: ", "Открой этот локальный отчёт: ")
    tell(str(report.resolve()))
    msg("Invented data only. Enter a number, ? for a hint, - to skip; EOF or Ctrl-C cancels. Nothing is sent.",
        "Здесь только вымышленные данные. Введи число, ? для подсказки или - для пропуска. Ctrl-C отменяет. Отправки нет.")
    outcomes = {}
    try:
        for key, answer, prompt, hint in TASKS:
            tell(prompt[index])
            assisted = False
            while True:
                choice = read("> ").strip()
                if choice == "?":
                    assisted = True
                    tell(hint[index])
                elif choice == "-":
                    outcomes[key] = "skipped"
                    break
                elif 0 < len(choice) <= 6 and choice.isascii() and choice.isdecimal():
                    outcomes[key] = ("correct" if int(choice) == int(answer) else "incorrect") + (
                        "_after_hint" if assisted else "_unaided")
                    break
                else:
                    msg("Use a number, ? or - (no notes).", "Введи число, ? или - (без комментариев).")
        receipt = {"schema": "wirescope.first_use_pilot.v1", "demo_snapshot": 1,
                   "basis": "unverified_local_exercise", "outcomes": outcomes}
        preview = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
        tell(preview)
        msg("Save exactly this summary locally? y = save; anything else = discard.",
            "Сохранить у себя именно эту сводку? y = сохранить; любой другой ответ = не сохранять.")
        if read("> ").strip().lower() == "y":
            # Never replaces an existing result, even if it appeared during the exercise.
            fd = os.open(directory / "feedback.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(preview)
            msg("Saved locally; nothing sent.", "Сохранено локально; ничего не отправлено.")
        else:
            msg("No feedback saved.", "Сводка не сохранена.")
    except (EOFError, KeyboardInterrupt):
        msg("Cancelled; no feedback saved.", "Отменено; сводка не сохранена.")
        return 1
    except FileExistsError:
        msg("Existing feedback file left unchanged.", "Уже существующий файл сводки не изменён.")
        return 2
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_directory", type=Path)
    parser.add_argument("--lang", choices=("en", "ru"), default="en")
    args = parser.parse_args()
    raise SystemExit(run(args.new_directory, args.lang))

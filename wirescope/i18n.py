from __future__ import annotations

import argparse
import locale
import os
from typing import Any, Dict, Iterable, Optional


SUPPORTED_LANGUAGES = ("auto", "en", "ru")
_language = "en"

_RU: Dict[str, str] = {
    "usage: ": "использование: ",
    "options": "параметры",
    "optional arguments": "необязательные аргументы",
    "positional arguments": "позиционные аргументы",
    "show this help message and exit": "показать справку и выйти",
    "Show this help message and exit.": "Показать справку и выйти.",
    "Privacy-first terminal network observability": "Локальная диагностика и наблюдение за сетью",
    "continuously refreshed terminal dashboard": "интерактивный мониторинг сети в реальном времени",
    "show task-first ready-to-run workflows": "показать готовые сценарии по задачам",
    "filter by goal, such as vpn, share, capture, or ci": "фильтр по задаче, например vpn, share, capture или ci",
    "output the versioned machine-readable workflow catalog": "вывести версионированный машиночитаемый каталог сценариев",
    "show a passive aggregate status line for terminals and menu-bar tools": "показать пассивную агрегированную строку статуса для терминала и строки меню",
    "keep the aggregate status live until stopped": "обновлять агрегированный статус до остановки",
    "live refresh interval in seconds (0.25–10)": "интервал живого обновления в секундах (0,25–10)",
    "counter sample time for one-shot traffic rates (0–2)": "время замера счётчиков для разовой скорости трафика (0–2)",
    "stop live status after N seconds; 0 runs until stopped": "остановить живой статус через N секунд; 0 — работать до остановки",
    "print only one metric in human-readable mode": "показать только одну метрику в человекочитаемом режиме",
    "show a readable multi-line aggregate summary": "показать удобную многострочную агрегированную сводку",
    "exit with status 1 unless the passive state is fully connected": "завершить с кодом 1, если пассивное состояние не полностью подключено",
    "output one versioned machine-readable status report": "вывести один версионированный машиночитаемый отчёт статуса",
    "output compact status reports as JSONL": "выводить компактные отчёты статуса в JSONL",
    "passively watch matching applications, endpoints, routes, or states": "пассивно наблюдать за совпадающими приложениями, адресами, маршрутами или состояниями",
    "repeatable case-insensitive term": "повторяемое условие без учёта регистра",
    "Repeat values within a field for OR; different fields and the legacy term group are AND. No DNS lookup or packet payload. Use --demo for an offline example.": "Повтор одного поля означает ИЛИ; разные поля и группа --match/--saved объединяются через И. Нет DNS-запросов и чтения содержимого пакетов. Для офлайн-примера — --demo.",
    "Offline example: wirescope watch --demo --process Browser --process Editor --protocol TCP --port 443": "Офлайн-пример: wirescope watch --demo --process Browser --process Editor --protocol TCP --port 443",
    "replay invented offline socket samples (no live sensor or saved rules)": "воспроизвести вымышленные снимки без живого датчика и сохранённых правил",
    "exact observed process name, repeatable": "точное видимое имя процесса, можно повторять",
    "exact observed process ID, repeatable": "точный видимый PID, можно повторять",
    "remote IP, CIDR, or exact observed hostname (no DNS lookup), repeatable": "IP, CIDR или точное видимое имя удалённого узла (без DNS), можно повторять",
    "TCP or UDP, repeatable": "TCP или UDP, можно повторять",
    "exact remote port 1–65535, repeatable": "точный удалённый порт 1–65535, можно повторять",
    "exact local port 1–65535, repeatable": "точный локальный порт 1–65535, можно повторять",
    "exact observed socket state, repeatable": "точное видимое состояние сокета, можно повторять",
    "inferred route category, repeatable": "предполагаемая категория маршрута, можно повторять",
    "IP address family, repeatable": "семейство IP-адресов, можно повторять",

    "watch duration in seconds (0–86400); 0 takes one snapshot": "длительность наблюдения в секундах (0–86400); 0 — один снимок",
    "seconds between bounded snapshots (0.25–10)": "секунды между ограниченными снимками (0,25–10)",
    "also match local/listening sockets": "также учитывать локальные и слушающие сокеты",
    "maximum stored change events (1–500)": "максимум сохранённых событий изменений (1–500)",
    "maximum matching connections per snapshot (1–500)": "максимум совпавших соединений в одном снимке (1–500)",
    "write the complete result to a private JSON artifact": "записать полный результат в приватный JSON-артефакт",
    "print one machine-readable report": "вывести один машиночитаемый отчёт",
    "stream matching changes followed by the final report": "выводить совпавшие изменения, затем итоговый отчёт",
    "include enabled rules from the shared app and CLI watchlist": "добавить активные правила из общего списка приложения и CLI",
    "manage the private watchlist shared by the app, CLI, and terminal dashboard": "управлять приватным списком наблюдения для приложения, CLI и терминальной панели",
    "output machine-readable watchlist status": "вывести машиночитаемое состояние списка",
    "list saved watch rules": "показать сохранённые правила наблюдения",
    "hide paused rules": "скрыть приостановленные правила",
    "add one or more exact watch terms": "добавить одно или несколько точных условий",
    "add the rules in a paused state": "добавить правила в приостановленном состоянии",
    "remove one or more exact watch terms": "удалить одно или несколько точных условий",
    "resume one or more exact watch terms": "возобновить одно или несколько условий",
    "pause one or more exact watch terms": "приостановить одно или несколько условий",
    "remove every saved watch rule": "удалить все сохранённые правила",
    "confirm removal of all rules": "подтвердить удаление всех правил",
    "print the shared watchlist path": "показать путь к общему списку",
    "output machine-readable watchlist path": "вывести машиночитаемый путь к списку",
    "write a private portable watchlist JSON file": "записать приватный переносимый JSON списка",
    "merge a portable watchlist JSON file": "объединить с переносимым JSON списка",
    "replace instead of merging current rules": "заменить текущие правила вместо объединения",
    "print one non-interactive snapshot": "напечатать один снимок без интерактивного интерфейса",
    "stream versioned bounded JSONL records": "выводить версионированный ограниченный JSONL-поток",
    "safe passive internet and network check": "безопасная пассивная проверка интернета и сети",
    "also run explicit external DNS, TLS, HTTP and speed probes": "также запустить внешние DNS, TLS, HTTP и speed-проверки",
    "output machine-readable JSON": "вывести машиночитаемый JSON",
    "interface language for human-readable output": "язык справки и человекочитаемого вывода",
    "check local runtime capabilities": "проверить доступные локальные сенсоры",
    "list TCP/UDP sockets with owning processes": "показать TCP/UDP-соединения и процессы-владельцы",
    "show IPv4 routing table": "показать таблицу IPv4-маршрутов",
    "show resolvers and resolve a domain": "показать DNS-резолверы и разрешить домен",
    "inspect VPN interfaces and default routes": "проверить VPN-интерфейсы и маршруты по умолчанию",
    "show interfaces, addresses and traffic counters": "показать интерфейсы, адреса и счётчики трафика",
    "run ping, DNS, TLS and HTTP probes": "запустить ping, DNS, TLS и HTTP-проверки",
    "open the interactive dashboard": "открыть интерактивную панель",
    "Data stays local and sensitive fields are redacted by default.": "Данные остаются на Mac, чувствительные поля скрываются по умолчанию.",
    "case-insensitive process filter": "фильтр процесса без учёта регистра",
    "maximum rows in text or JSON output": "максимум строк в текстовом или JSON-выводе",
    "stop JSON stream after N seconds; 0 runs until stopped": "остановить JSON-поток через N секунд; 0 — работать до остановки",
}


def resolve_language(explicit: Optional[str] = None, config: Optional[Dict[str, Any]] = None) -> str:
    config = config or {}
    configured = explicit or os.environ.get("WIRESCOPE_LANGUAGE")
    if not configured:
        ui = config.get("ui", {})
        configured = ui.get("language") if isinstance(ui, dict) else None
    configured = str(configured or "auto").lower()
    if configured not in SUPPORTED_LANGUAGES:
        configured = "auto"
    if configured == "auto":
        system = locale.getlocale()[0] or os.environ.get("LANG", "")
        return "ru" if str(system).lower().startswith("ru") else "en"
    return configured


def language_from_argv(argv: Iterable[str]) -> Optional[str]:
    values = list(argv)
    for index, value in enumerate(values):
        if value.startswith("--language="):
            return value.split("=", 1)[1]
        if value == "--language" and index + 1 < len(values):
            return values[index + 1]
    return None


def set_language(language: str) -> None:
    global _language
    _language = language if language in ("en", "ru") else "en"
    argparse._ = tr  # argparse's own headings and standard errors use the selected language where mapped.


def current_language() -> str:
    return _language


def tr(message: str) -> str:
    return _RU.get(message, message) if _language == "ru" else message


class LocalizedHelpFormatter(argparse.RawDescriptionHelpFormatter):
    def _get_help_string(self, action: argparse.Action) -> str:
        return tr(action.help or "")


class LocalizedArgumentParser(argparse.ArgumentParser):
    """Keep localized action help on every nested subcommand parser."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("formatter_class", LocalizedHelpFormatter)
        super().__init__(*args, **kwargs)

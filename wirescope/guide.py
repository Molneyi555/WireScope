from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence


_TASKS: Sequence[Dict[str, Any]] = (
    {
        "id": "offline-demo",
        "group": "setup",
        "title": "Explore an offline synthetic demo",
        "description": "Open a realistic example without using your network or personal data.",
        "command": "wirescope demo",
        "safety": "offline",
        "artifact": "share-safe-html",
        "privilege": "user",
        "tags": ("demo", "sample", "offline", "first run"),
    },
    {
        "id": "dashboard",
        "group": "monitor",
        "title": "Open the live dashboard",
        "description": "Watch applications, sockets, traffic, routes, DNS, VPN state, and bounded local changes.",
        "command": "wirescope",
        "safety": "passive",
        "artifact": None,
        "privilege": "user",
        "tags": ("live", "tui", "now", "traffic", "connections"),
    },
    {
        "id": "passive-check",
        "group": "monitor",
        "title": "Check the network safely",
        "description": "Summarize the visible internet path without contacting an external test host.",
        "command": "wirescope check",
        "safety": "passive",
        "artifact": None,
        "privilege": "user",
        "tags": ("status", "health", "internet", "safe"),
    },
    {
        "id": "status-line",
        "group": "monitor",
        "title": "Keep a compact network status visible",
        "description": "Show passive aggregate traffic, connection, VPN, warning, or Watchlist counts in a shell, tmux, or menu-bar tool.",
        "command": "wirescope status --watch --metric traffic",
        "safety": "passive",
        "artifact": None,
        "privilege": "user",
        "tags": ("status", "glance", "terminal", "shell", "tmux", "menu bar", "widget", "traffic"),
    },
    {
        "id": "watch",
        "group": "monitor",
        "title": "Watch an application or endpoint",
        "description": "Passively report when matching visible sockets appear, change, or disappear without blocking traffic.",
        "command": "wirescope watch --match Browser --duration 60",
        "safety": "passive",
        "artifact": None,
        "privilege": "user",
        "tags": ("watchlist", "monitor", "process", "endpoint", "socket", "changes"),
    },
    {
        "id": "shared-watchlist",
        "group": "monitor",
        "title": "Reuse one Watchlist everywhere",
        "description": "Save enabled or paused rules once, then use them in the app, CLI watcher, and interactive terminal dashboard.",
        "command": "wirescope watchlist add Browser :443 && wirescope watch --saved --duration 60",
        "safety": "passive",
        "artifact": "private-watchlist",
        "privilege": "user",
        "tags": ("watchlist", "saved", "shared", "app", "tui", "terminal"),
    },
    {
        "id": "active-check",
        "group": "diagnose",
        "title": "Run a full internet check",
        "description": "Explicitly run DNS, latency, TLS, HTTP, and macOS networkQuality probes.",
        "command": "wirescope check --active",
        "safety": "active-network",
        "artifact": None,
        "privilege": "user",
        "tags": ("speed", "latency", "dns", "tls", "http", "quality"),
    },
    {
        "id": "slow-internet",
        "group": "diagnose",
        "title": "Explain slow internet",
        "description": "Start with bounded passive evidence and request an explicit probe only when it is needed.",
        "command": "wirescope diagnose --scenario slow-internet",
        "safety": "passive",
        "artifact": None,
        "privilege": "user",
        "tags": ("slow", "latency", "diagnostic"),
    },
    {
        "id": "vpn-bypass",
        "group": "diagnose",
        "title": "Investigate VPN routing",
        "description": "Explain directly observed routes and connections without claiming an unobserved public egress.",
        "command": "wirescope diagnose --scenario vpn-bypass",
        "safety": "passive",
        "artifact": None,
        "privilege": "user",
        "tags": ("vpn", "leak", "route", "tunnel"),
    },
    {
        "id": "record",
        "group": "capture",
        "title": "Record a durable investigation",
        "description": "Capture socket and network-state changes into a private, correlated session database.",
        "command": "wirescope session record --duration 60 -o investigation.wsdb",
        "safety": "passive",
        "artifact": "private-wsdb",
        "privilege": "user",
        "tags": ("capture", "session", "history", "evidence"),
    },
    {
        "id": "import",
        "group": "capture",
        "title": "Import existing evidence",
        "description": "Convert HAR, JSONL, PCAP, NetLog, QLOG, Zeek, or Suricata evidence into a session.",
        "command": "wirescope session import INPUT -o investigation.wsdb",
        "safety": "local-read",
        "artifact": "private-wsdb",
        "privilege": "user",
        "tags": ("har", "pcap", "netlog", "qlog", "zeek", "suricata"),
    },
    {
        "id": "explain",
        "group": "investigate",
        "title": "Explain session findings",
        "description": "Run reviewed data-only rules, then inspect the evidence chain behind each result.",
        "command": "wirescope session analyze investigation.wsdb --builtin-pack core && wirescope session findings investigation.wsdb",
        "safety": "local-read-write",
        "artifact": "updates-session-findings",
        "privilege": "user",
        "tags": ("findings", "rules", "why", "evidence"),
    },
    {
        "id": "compare",
        "group": "investigate",
        "title": "Compare two investigations",
        "description": "Review bounded metric, topology, DNS, route, TLS, and finding changes.",
        "command": "wirescope session diff before.wsdb after.wsdb",
        "safety": "local-read",
        "artifact": None,
        "privilege": "user",
        "tags": ("diff", "change", "regression", "baseline"),
    },
    {
        "id": "share-report",
        "group": "share",
        "title": "Create a share-safe report",
        "description": "Build an offline HTML derivative with strict second-pass sanitization and an explicit review notice.",
        "command": "wirescope session report investigation.wsdb -o report.html --share-safe",
        "safety": "local-read",
        "artifact": "share-safe-html",
        "privilege": "user",
        "tags": ("report", "html", "redact", "share", "export"),
    },
    {
        "id": "website",
        "group": "capture",
        "title": "Profile a website",
        "description": "Launch an isolated Chromium profile and produce bounded local analysis artifacts.",
        "command": "wirescope web https://example.com --share-safe",
        "safety": "active-network",
        "artifact": "private-recording-and-share-safe-derivatives",
        "privilege": "user",
        "tags": ("browser", "web", "performance", "privacy", "har"),
    },
    {
        "id": "ci-gate",
        "group": "automate",
        "title": "Gate network regressions in CI",
        "description": "Fail on selected bounded changes while preserving explicit unknown and truncated outcomes.",
        "command": "wirescope session diff before.wsdb after.wsdb --check --fail-on new-findings --fail-on new-domains",
        "safety": "local-read",
        "artifact": None,
        "privilege": "user",
        "tags": ("ci", "automation", "gate", "sarif", "regression"),
    },
    {
        "id": "doctor",
        "group": "setup",
        "title": "Check local capabilities",
        "description": "Explain which native sensors and optional tools are available on this Mac.",
        "command": "wirescope doctor",
        "safety": "local-read",
        "artifact": None,
        "privilege": "user",
        "tags": ("setup", "capabilities", "permissions", "tools"),
    },
)


_RU: Dict[str, tuple[str, str]] = {
    "offline-demo": ("Попробовать офлайн-демо", "Пример на вымышленных данных без доступа к сети и личной информации."),
    "dashboard": ("Открыть живую панель", "Наблюдать приложения, соединения, трафик, маршруты, DNS, VPN и локальные изменения."),
    "passive-check": ("Безопасно проверить сеть", "Сводка видимого интернет-пути без обращений к внешним тестовым узлам."),
    "status-line": ("Закрепить компактный статус сети", "Показывать пассивные агрегаты трафика, соединений, VPN, предупреждений или Watchlist в shell, tmux или строке меню."),
    "watch": ("Следить за приложением или узлом", "Пассивно сообщать о появлении, изменении и исчезновении совпадающих видимых соединений."),
    "shared-watchlist": ("Один список наблюдения везде", "Сохранить активные и приостановленные правила один раз и использовать их в приложении, CLI и интерактивной терминальной панели."),
    "active-check": ("Запустить полную интернет-проверку", "Явно выполнить DNS, latency, TLS, HTTP и macOS networkQuality проверки."),
    "slow-internet": ("Объяснить медленный интернет", "Начать с пассивных данных и запросить активную проверку только при необходимости."),
    "vpn-bypass": ("Исследовать маршрутизацию VPN", "Объяснить наблюдаемые маршруты и соединения без догадок о невидимом внешнем адресе."),
    "record": ("Записать расследование", "Сохранить изменения соединений и состояния сети в приватную связанную базу сессии."),
    "import": ("Импортировать готовые данные", "Преобразовать HAR, JSONL, PCAP, NetLog, QLOG, Zeek или Suricata в сессию."),
    "explain": ("Объяснить выводы сессии", "Запустить проверенные правила и просмотреть цепочку доказательств каждого результата."),
    "compare": ("Сравнить два расследования", "Посмотреть ограниченные изменения метрик, топологии, DNS, маршрутов, TLS и выводов."),
    "share-report": ("Создать отчёт для передачи", "Собрать офлайн-HTML со строгой повторной очисткой и напоминанием о проверке."),
    "website": ("Профилировать сайт", "Запустить изолированный Chromium и создать локальные ограниченные артефакты анализа."),
    "ci-gate": ("Проверять регрессии в CI", "Завершать проверку ошибкой при выбранных изменениях, сохраняя unknown/truncated состояния."),
    "doctor": ("Проверить возможности Mac", "Объяснить, какие системные сенсоры и дополнительные инструменты доступны."),
}


_GROUP_TITLES = {
    "en": {
        "monitor": "MONITOR",
        "diagnose": "DIAGNOSE",
        "capture": "CAPTURE",
        "investigate": "INVESTIGATE",
        "share": "SHARE",
        "automate": "AUTOMATE",
        "setup": "SETUP",
    },
    "ru": {
        "monitor": "НАБЛЮДЕНИЕ",
        "diagnose": "ДИАГНОСТИКА",
        "capture": "ЗАПИСЬ",
        "investigate": "РАССЛЕДОВАНИЕ",
        "share": "ПЕРЕДАЧА",
        "automate": "АВТОМАТИЗАЦИЯ",
        "setup": "НАСТРОЙКА",
    },
}


_RU_METADATA = {
    "safety": {
        "offline": "без сети",
        "passive": "пассивно",
        "active-network": "активная сеть",
        "local-read": "локальное чтение",
        "local-read-write": "локальное чтение и запись",
    },
    "privilege": {"user": "без sudo"},
    "artifact": {
        "private-wsdb": "приватная WSDB",
        "updates-session-findings": "обновляет выводы сессии",
        "share-safe-html": "очищенный HTML для передачи",
        "private-recording-and-share-safe-derivatives": "приватная запись и очищенные производные",
        "private-watchlist": "приватный JSON списка наблюдения",
    },
}


def build_guide(topic: Optional[str] = None) -> Dict[str, Any]:
    query = (topic or "").strip().lower()
    tasks: List[Dict[str, Any]] = []
    for source in _TASKS:
        russian = _RU.get(source["id"], ("", ""))
        searchable = " ".join(
            (
                source["id"],
                source["group"],
                source["title"],
                source["description"],
                *source["tags"],
                *russian,
                _GROUP_TITLES["ru"].get(source["group"], ""),
            )
        ).lower()
        if query and query not in searchable:
            continue
        tasks.append({key: value for key, value in source.items() if key != "tags"})
    return {
        "schema_version": 1,
        "kind": "wirescope-guide",
        "topic": topic,
        "task_count": len(tasks),
        "tasks": tasks,
        "safety": {
            "default": "passive-or-local",
            "active_network_is_explicit": True,
            "artifacts_are_private_unless_marked_share_safe": True,
        },
    }


def format_guide(report: Dict[str, Any], language: str = "en") -> str:
    selected_language = "ru" if language == "ru" else "en"
    count = int(report.get("task_count", 0))
    if selected_language == "ru":
        lines = [f"WireScope · готовые сценарии: {count}"]
    else:
        lines = [f"WireScope guide · {count} ready-to-run workflows"]
    current_group: Optional[str] = None
    for task in report.get("tasks", []):
        group = str(task["group"])
        if group != current_group:
            current_group = group
            lines.extend(("", _GROUP_TITLES[selected_language].get(group, group.upper())))
        title = str(task["title"])
        description = str(task["description"])
        if selected_language == "ru" and task["id"] in _RU:
            title, description = _RU[task["id"]]
        artifact = task.get("artifact")
        safety = str(task["safety"])
        privilege = str(task["privilege"])
        if selected_language == "ru":
            safety = _RU_METADATA["safety"].get(safety, safety)
            privilege = _RU_METADATA["privilege"].get(privilege, privilege)
            if artifact:
                artifact = _RU_METADATA["artifact"].get(str(artifact), str(artifact))
        metadata = f"{safety} · {privilege}"
        if artifact:
            metadata += f" · {artifact}"
        lines.extend((f"  {title}", f"    {description}", f"    $ {task['command']}", f"    {metadata}"))
    if selected_language == "ru":
        lines.extend(("", "Активные сетевые проверки всегда помечены явно. Для машинного каталога добавьте --json."))
    else:
        lines.extend(("", "Active network probes are always labeled explicitly. Add --json for the machine-readable catalog."))
    return "\n".join(lines)

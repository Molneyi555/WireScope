# WireScope for iPhone — iOS 18+

Open `WireScopeIOS.xcodeproj` in Xcode. Select scheme `WireScopeIOS`. For a physical iPhone select your Apple development team for both app and Live Activity targets, adjusting bundle identifiers if required.

## Features

- Actionable network overview with connection status, IPv6 support, data-saving/expensive flags and up to 200 in-memory path changes.
- HTTPS HEAD checks accepting either a bare domain or an HTTPS URL. No redirects, cookies, credentials or response caching. Resource timeout: 20 seconds. Errors include next steps. Query strings, fragments and credentials are rejected.
- System DNS A/AAAA lookup with independent family results, cancellation and a six-second timeout per family. Cached answers are possible; this is not an authoritative DNS-zone viewer.
- TCP-port checks with a five-second timeout, presets and custom ports from 1 to 65535. No application payload is sent.
- Stability check: six TCP connections separated by one second, a latency chart, mean/range for successful connections only, failure counts and per-attempt errors. TCP duration includes name resolution; this is not ICMP ping, packet-loss measurement, or a bandwidth test.
- Offline IPv4 subnet calculator, including /0, /31 and /32.
- Up to 200 HTTPS results and 200 tool results saved atomically with complete file protection. Search, details, text export, individual deletion and confirmed journal clearing. The HTTP result filter applies only to HTTPS; tool results are searchable by target/tool name.
- HTTPS Live Activity and Dynamic Island, including a distinct failed-request icon. The system controls availability; completion ends the activity, allowing a lock-screen result for 60 seconds.
- Russian UI, native navigation, system light/dark surfaces, scalable text and accessibility labels for controls/charts.

Network operations run only after pressing Start. Tool operations stop on navigation away or when the app becomes inactive. HTTPS requests retain a short background execution window; there is no continuous background monitor. Local-network permission is requested by iOS when needed for a user-selected local target.

Saved tool reports include target host/IP, port, returned IPs and sample errors. HTTPS history retains hostname, timestamp, status and duration; full URL, headers and bodies are not saved. Shared reports reveal these recorded fields. No account, telemetry, or WireScope backend is used.

## Build and tests

```sh
xcodebuild -project iosapp/WireScopeIOS.xcodeproj -scheme WireScopeIOS \
  -sdk iphonesimulator -configuration Debug \
  -derivedDataPath /tmp/wirescope-ios-build CODE_SIGNING_ALLOWED=NO build
swift test --package-path iosapp --scratch-path /tmp/wirescope-ios-tests
```

The separate Swift package tests the actual model and network adapter source on macOS. It is not a replacement for iPhone runtime tests.

## Scope and research

See [competitor research and design decisions](docs/COMPETITORS.md). No Mac Python engine, other-app connections, VPN inspection, packet capture, LAN inventory, ICMP/traceroute, bandwidth testing or Mac remote connection is claimed.

## Device acceptance

Check Wi-Fi/cellular transitions, no-network errors, denied local-network access, VoiceOver, accessibility text sizes, light/dark appearance and Live Activity lifecycle on a signed physical iPhone. Simulator networking uses the Mac's network; it does not validate cellular behavior.

## Verification — 2026-09-26

- Final app and ActivityKit extension built successfully using Xcode 27 / iOS Simulator 27 SDK, arm64 and x86_64, with an iOS 18 minimum target.
- Seven Swift tests passed: input validation, subnet edge cases, failure-aware statistics, record encoding, early cancellation, real loopback TCP connectivity and bounded missing-name DNS handling.
- Installed and launched on the booted iPhone 17 Pro / iOS 26.5 simulator.
- Exercised the real UI: DNS for example.com returned IPv4/IPv6; the TCP stability run completed six connections and rendered its chart, summary and individual results.
- Physical-device networking, local-network permission denial, VoiceOver, accessibility text sizes and lock-screen Live Activity behavior still require device acceptance.

## Open an offline packet summary on iPhone

To try it without a capture, open [the synthetic demo summary](docs/packet-summary-demo.json) in Files: it contains 3 records, with 1 truncated at capture. Or, from the repository root, export aggregate counts from one existing, authorized capture:

```sh
python3 -c 'from wirescope.sdk import review_packet_file; import json, sys; print(json.dumps(review_packet_file(sys.argv[1]), indent=2))' example.pcapng > review.json
```

Transfer **review.json**, not the capture, to Files. Choose an already-downloaded file under **Инструменты → Без подключения → Отчёт о пакетах**. This read-only screen accepts the ASCII JSON emitted by SDK v1, up to 16 KiB, for complete classic PCAP 2.4 and PCAPNG 1.0 summaries. It checks consistency across record, header and clock counts; unsupported reports are not shown as empty captures. No traffic is collected, no report is saved to history, and HTTP request count and process attribution remain unknown. Opening a cloud-only document in Files may require the file provider to download it. This viewer checks structure and totals, not authenticity.

### Офлайн-сравнение HAR (SDK v1)
На компьютере сформируйте JSON-сводку с помощью wirescope.sdk.compare_har_files.
На iPhone выберите **Инструменты → Без подключения → Сравнение HAR → Открыть сводку из Файлов**.
Выбирается один заранее сохранённый локальный JSON (до 16 КиБ), **не** исходные HAR.
Сводка и имя файла не попадают в журнал; при закрытии экрана результат очищается.

Отдельно показаны количество запросов, ошибки HTTP, интервал запросов, событие
onLoad, размер тел и передача ответов. Разница — «после минус до», только если
создатель сводки подтвердил одинаковую нагрузку. Для передачи также нужен один
и тот же однородный метод подсчёта. «Нет данных» не означает ноль, а эти шесть
показателей не сравнивают содержимое отдельных запросов.

Приложение принимает ограниченный числовой профиль SDK: счётчики/байты в Int64,
не более 25 000 запросов на сторону, время в пределах ±(2^53−1) мс в десятичной
записи, совместимой с конечным Double из SDK. Неподдерживаемые числа, нестыковки,
дополнительные или дублирующиеся поля отклоняются; сводка не подписана и не
удостоверяет автора. Проверка примеров без сети (из корня):

    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 iosapp/docs/verify_har_comparison_fixtures.py

### Лимиты записи: минимальный отчёт CI

На компьютере создайте JSON командой, например:

    python3 -m wirescope budget example.har --max-requests 100 --max-http-errors 0 --max-transfer 1MiB --summary-json -o receipt.json

В приложении выберите «Инструменты → Без подключения → Лимиты записи» и откройте
именно receipt.json. PASS означает, что измерения не превосходят выбранные
пределы (равенство допустимо). FAIL означает, что превышен хотя бы один предел:
отчёт показывает значение, лимит и превышение. Для CLI это коды 0 и 1. Если
данных недостаточно или вход неверен, CLI возвращает 2 и не создаёт новый
отчёт. Старый файл от другого запуска не подтверждает результат нового.

Это локальный просмотр, а не повторное измерение и не проверка подлинности.
Поддерживаются только неизменённые по структуре минимальные отчёты версии 1
с целыми неотрицательными значениями Int64 для количества запросов, ответов
с ошибкой HTTP и переданных байтов. Неподдерживаемая проверка отклоняет весь
отчёт (результат неизвестен). Другие поля, повторяющиеся ключи, несовпадение
сводных значений или списка нарушений тоже не принимаются. Принимается
только выбранный обычный файл до 16 КиБ, не ссылка. Никаких URL, заголовков,
байтов пакетов или имён процессов. Отчёт не сохраняется в истории.

Проверка трёх примеров против настоящего CLI и случая без отчёта, без сети:

    python3 -B iosapp/scripts/check_budget_interop.py

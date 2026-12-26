# Troubleshooting / Решение проблем

| Symptom / Симптом | What to check / Действие |
|---|---|
| `python3: command not found` or Python <3.9 / Python не найден | Use a trusted local Python installation (3.9+). Confirm `python3 --version`; installing Python may itself require network or permissions. Do not execute arbitrary installation scripts. / Проверь интерпретатор; демонстрация сама не устанавливает Python. |
| `No module named wirescope` / Нет модуля | Change into the existing checked-out folder containing `wirescope/__init__.py`, use `python3 -m wirescope --version`. Or use a previously obtained verified wheel in an isolated venv, without downloading dependencies. / Запускай из корня проекта либо локального окружения. |
| Already exists / Файл демо уже существует | Choose a new output name; synthetic demo never overwrites. / Задай другое имя. |
| No parent directory / Нет папки для отчёта | Create the intended local directory and check that it is writable. Never solve a file-permission error by running the whole tool as root. / Укажи доступную папку, не запускай всё через sudo. |
| Cannot open HTML / HTML не открывается | Open the newly created local file in a browser. It works offline and needs no server. Check version and metrics using DEMO-SNAPSHOT.md. / Не запускай сервер; открой локальный файл. |
| Sensor unavailable / Датчик недоступен | The offline demo does not depend on sensors. For real macOS use, `wirescope doctor` lists capabilities; unavailable means unknown, not a network failure. Review/redact its output before sharing. / Офлайн-демо работает без датчиков; отсутствие датчика не означает аварию. |
| Permission denied, SSID hidden, incomplete sockets / Отказ в доступе | macOS privacy and privilege restrictions can hide metadata. Use the minimum authorized permissions documented for that sensor; continue with offline evidence if permission is denied. / Не обходи ограничения и не предоставляй лишние права. |
| Native app won't install or launch / Не запускается приложение | A source candidate is not a signed notarized release. Verify trusted builds and supported macOS version (14+ for the app). Don't disable Gatekeeper or claim iPhone support from a simulator build. / Исходники не являются подписанным приложением; не отключай защиту macOS. |
| Malformed HAR or unknown timing / Ошибка структуры HAR | Use a valid UTF-8 HAR (UTF-8 BOM accepted), within the parser limits. Missing timing remains unknown; JSON/CSV can retain unknown durations when HAR export cannot. Use a minimal invented reproduction, not the underlying private capture. / Исправь структуру и кодировку, не выдумывай неизвестное время. |
| Source artifact changed during ingest / Источник изменился при импорте | The importer deliberately rolls back if bytes or file identity/metadata change during reading. On macOS, background file metadata updates may cause a conservative rejection even with unchanged bytes. Wait until recording/sync is finished and import a stable local copy to a new destination; keep the original and do not disable verification. / Дождись завершения записи и синхронизации, повтори импорт стабильной локальной копии в новый файл. Не отключай проверку. |
| `--preview` seems not to verify the file / Предпросмотр не проверяет файл | Correct by design: it explains the policy without opening the source. It cannot certify anonymization. / Это описание правил, а не анализ содержания. |
| Share-safe still shows domains or counts / Остались домены | Intended for interpretation; these too can identify activity. Keep output local if in doubt. / Это нормальная граница редактирования, проверь вручную. |

The local candidate's offline tests do not establish native UI, real sensor,
physical-device, or remote CI behavior.

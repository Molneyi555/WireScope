"""Value-free export policy preview. Describes policy, never certifies content."""
from __future__ import annotations

from typing import Any, Dict, Optional

from .redact import RedactionRules, strict_share_safe_rules


def export_preview(kind: str, output_format: str, *, private: bool,
                   rules: Optional[RedactionRules] = None) -> Dict[str, Any]:
    """Describe possible disclosure before opening even the source file.

    This is deliberately not a measured redaction inventory: the format can
    omit fields, custom rules can hide further values and input may be invalid.
    Never echo a source/destination path or user-supplied glob.
    """
    formats = {"recording": {"json", "csv", "har", "html"},
               "session": {"json", "jsonl", "html"}}
    if kind not in formats or output_format not in formats[kind]:
        raise ValueError("unsupported export preview format")
    labels = ["domain names", "timestamps, timings, byte counts and aggregate metrics"]
    if kind == "recording":
        labels += ["HTTP methods, statuses and protocols", "URL structures and names of query parameters"]
        if output_format != "csv":
            labels.append("header names")
        if output_format in {"json", "html"}:
            labels += ["findings, source metadata and free-form text"]
    else:
        labels += ["event categories, identifiers and free-form text", "event payloads"]
        if output_format != "jsonl":
            labels += ["summaries, findings, entity labels and attachment metadata"]
    hidden = ["raw input files, database and attachments are not embedded"]
    if private:
        labels += ["unredacted paths, addresses and other identifiers may remain"]
    else:
        policy = strict_share_safe_rules(rules)
        flags = {
            "header values": policy.redact_all_headers,
            "URL query values": policy.redact_all_query_values,
            "URL paths": policy.redact_url_paths,
            "URL fragments": policy.remove_url_fragments,
            "IP addresses": policy.redact_ip_addresses,
            "email addresses": policy.redact_email_addresses,
            "hardware addresses": policy.redact_hardware_addresses,
            "recognized local paths and identifier fields": policy.redact_local_paths,
            "recognized secret formats and high-entropy candidates":
                policy.detect_value_secrets and policy.detect_high_entropy,
        }
        hidden.extend(label for label, enabled in flags.items() if enabled)
        if kind == "recording":
            hidden.append("source file path or basename in report metadata")
        elif output_format != "jsonl":
            hidden.append("source database path and attachment reference URIs")
    if kind == "recording" and output_format == "csv":
        hidden.append("request/response headers, bodies and full findings objects are not CSV columns")
    elif kind == "recording" and output_format == "har":
        hidden.append("raw cookie arrays and bodies are not reconstructed")
    elif kind == "session" and output_format == "jsonl":
        hidden.append("session summary, entity, findings and attachment tables are not separate JSONL sections")
    counts = {"keys": len(rules.key_patterns) if rules else 0,
              "headers": len(rules.header_patterns) if rules else 0,
              "paths": len(rules.path_patterns) if rules else 0}
    # The strict policy uses additive patterns only for share-safe. Private
    # export never applies that second pass, even when flags were supplied.
    return {
        "schema_version": 1,
        "kind": kind,
        "format": output_format,
        "sharing_mode": "private" if private else "share-safe",
        "source_read": False,
        "source_validated": False,
        "writes_files": False,
        "human_review_required": True,
        "redaction_categories": hidden,
        "may_remain_visible": labels,
        "custom_rule_counts": counts,
        "custom_rules_applied_in_second_pass": bool(rules and not private),
        "limitations": [
            "Policy preview only: no export was generated, no input was read or validated.",
            "These categories describe intended handling, not a guarantee of detected or removed values.",
            "Other reporters, raw files, and databases are unaffected; inspect the actual derivative before sharing.",
        ],
    }


def format_export_preview(value: Dict[str, Any], language: str = "en") -> str:
    """Machine-readable category names stay stable across locales."""
    if language == "ru":
        names = {
            "domain names": "Доменные имена",
            "timestamps, timings, byte counts and aggregate metrics": "Время, длительности, объёмы и сводные метрики",
            "HTTP methods, statuses and protocols": "Методы HTTP, статусы и протоколы",
            "URL structures and names of query parameters": "Структура URL и имена параметров запроса",
            "header names": "Имена заголовков",
            "findings, source metadata and free-form text": "Выводы, метаданные источника и произвольный текст",
            "event categories, identifiers and free-form text": "Категории событий, идентификаторы и произвольный текст",
            "event payloads": "Данные событий",
            "summaries, findings, entity labels and attachment metadata": "Сводки, выводы, имена объектов и метаданные вложений",
            "unredacted paths, addresses and other identifiers may remain": "Пути, адреса и другие идентификаторы могут остаться без очистки",
            "raw input files, database and attachments are not embedded": "Исходные файлы, база данных и сами вложения не встраиваются",
            "header values": "Значения заголовков",
            "URL query values": "Значения параметров URL",
            "URL paths": "Пути URL",
            "URL fragments": "Фрагменты URL",
            "IP addresses": "IP-адреса",
            "email addresses": "Адреса электронной почты",
            "hardware addresses": "Аппаратные адреса",
            "recognized local paths and identifier fields": "Распознанные локальные пути и поля идентификаторов",
            "recognized secret formats and high-entropy candidates": "Распознанные форматы секретов и похожие случайные строки",
            "source file path or basename in report metadata": "Путь или имя исходного файла в метаданных отчёта",
            "source database path and attachment reference URIs": "Путь исходной базы и ссылки на вложенные файлы",
            "request/response headers, bodies and full findings objects are not CSV columns": "Заголовки, тела запросов и полные выводы не входят в CSV",
            "raw cookie arrays and bodies are not reconstructed": "Исходные массивы cookie и тела не восстанавливаются",
            "session summary, entity, findings and attachment tables are not separate JSONL sections": "Сводка сессии, таблицы объектов, выводов и вложений не входят в отдельные разделы JSONL",
        }
        return "\n".join([
            f"Политика будущего экспорта · {value['kind']} · {value['format']} · {value['sharing_mode']}",
            "Исходник не прочитан и не проверен; файлы не созданы.",
            "Скрывается политикой или не входит в формат:",
            *("  - " + names[label] for label in value["redaction_categories"]),
            "Может оставаться видимым:",
            *("  - " + names[label] for label in value["may_remain_visible"]),
            "Человек должен проверить результат. Это не гарантия отсутствия секретов.",
        ])
    return "\n".join([
        f"Export policy preview · {value['kind']} · {value['format']} · {value['sharing_mode']}",
        "No input read or validated; no files written.",
        "Redacted by policy or omitted from this format:",
        *("  - " + label for label in value["redaction_categories"]),
        "May remain visible:",
        *("  - " + label for label in value["may_remain_visible"]),
        "Additional rule groups (keys / headers / paths): " +
        " / ".join(str(value["custom_rule_counts"][name]) for name in ("keys", "headers", "paths")),
        "Human review required. This is not a guarantee that secrets are absent.",
    ])

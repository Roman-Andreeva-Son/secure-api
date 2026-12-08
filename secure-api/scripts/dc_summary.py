"""Печатает краткую сводку отчёта OWASP Dependency-Check (JSON) в формате Markdown.

Используется в CI: вывод добавляется в $GITHUB_STEP_SUMMARY, чтобы результат был виден
на странице запуска во вкладке Actions.
Запуск: python scripts/dc_summary.py reports/dependency-check-report.json
"""
import json
import sys


def main(path: str) -> int:
    print("## SCA: OWASP Dependency-Check")
    try:
        with open(path, encoding="utf-8") as f:
            report = json.load(f)
    except (OSError, ValueError) as exc:
        print(f"Отчёт не найден или повреждён: `{exc}`")
        return 0

    deps = report.get("dependencies", [])
    vulns = []
    print("| Зависимость | Пакет | Уязвимостей |")
    print("|---|---|---|")
    for dep in deps:
        packages = ", ".join(p.get("id", "") for p in dep.get("packages", [])) or "-"
        found = dep.get("vulnerabilities", [])
        vulns.extend((dep.get("fileName", "?"), v) for v in found)
        print(f"| {dep.get('fileName', '?')} | {packages} | {len(found)} |")

    print()
    if not vulns:
        print(f"**Проверено зависимостей: {len(deps)}. Известных уязвимостей не найдено.**")
        return 0
    print(f"**Найдено уязвимостей: {len(vulns)}**")
    print()
    print("| Зависимость | CVE | Severity |")
    print("|---|---|---|")
    for name, v in vulns:
        print(f"| {name} | {v.get('name', '?')} | {v.get('severity', '?')} |")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "reports/dependency-check-report.json"))

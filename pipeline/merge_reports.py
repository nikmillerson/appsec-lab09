import json
import os
from html import escape
from pathlib import Path

reports = [
    ("Semgrep", "sast/semgrep-report.json", "sast-reports/semgrep-report.json"),
    ("Checkov", "sast/checkov-report.json", "sast-reports/checkov-report.json"),
    ("Dependency-Check", "sca/dependency-check-report.json", "sca-reports/dependency-check-report.json"),
    ("Trivy", "trivy-report.json", "trivy-report/trivy-report.json"),
    ("ZAP", "dast/reports/zap-report.json", "dast-reports/zap-report.json"),
]


def findings(tool, data):
    if tool == "Semgrep":
        for hit in data["results"]:
            where = f'{hit["path"]}:{hit["start"]["line"]}'
            yield hit["check_id"], hit["extra"]["severity"], where, hit["extra"]["message"]

    elif tool == "Checkov":
        for hit in data["results"]["failed_checks"]:
            yield hit["check_id"], hit.get("severity") or "—", hit["file_path"], hit["check_name"]

    elif tool == "Dependency-Check":
        for dep in data["dependencies"]:
            for hit in dep.get("vulnerabilities", []):
                yield hit["name"], hit.get("severity", "—"), dep["fileName"], hit.get("description", "")

    elif tool == "Trivy":
        for target in data["Results"]:
            for hit in target.get("Vulnerabilities", []):
                where = f'{target["Target"]}: {hit["PkgName"]} {hit["InstalledVersion"]}'
                yield hit["VulnerabilityID"], hit["Severity"], where, hit.get("Title", "")
            for hit in target.get("Secrets", []):
                yield hit["RuleID"], hit["Severity"], target["Target"], hit.get("Title", "")

    elif tool == "ZAP":
        for site in data["site"]:
            for hit in site["alerts"]:
                for instance in hit.get("instances") or [{}]:
                    where = instance.get("uri") or site["@name"]
                    yield hit["pluginid"], hit["riskdesc"], where, hit["name"]


pipeline = Path(__file__).resolve().parent
artifacts = pipeline / "artifacts"
use_ci = os.getenv("GITHUB_ACTIONS") == "true" or artifacts.is_dir()
html = ['<!doctype html><html lang="ru"><meta charset="utf-8">',
        "<title>Отчёт DevSecOps</title><h1>Результаты сканирования</h1>"]

for tool, local_path, ci_path in reports:
    path = artifacts / ci_path if use_ci else pipeline / local_path
    html.append(f"<h2>{tool}</h2>")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        rows = list(findings(tool, data))
    except FileNotFoundError:
        html.append("<p>Отчёт не получен.</p>")
        continue
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        html.append(f"<p>Не удалось разобрать отчёт: {escape(str(error))}</p>")
        continue

    if (data.get("errors") or data.get("summary", {}).get("parsing_errors")
            or data.get("scanInfo", {}).get("analysisExceptions")):
        html.append("<p>Сканер сообщил об ошибках, но бывает такое, что результат может быть неполным</p>")
    html.append(f"<p>Записей в отчёте: {len(rows)}</p>")
    if rows:
        html.append('<table border="1"><tr><th>Правило / CVE</th><th>Уровень</th>'
                    '<th>Где найдено</th><th>Описание</th></tr>')
        for row in rows:
            cells = "".join(f"<td>{escape(str(value))}</td>" for value in row)
            html.append(f"<tr>{cells}</tr>")
        html.append("</table>")

html.append("</html>")
output = pipeline / "unified-report.html"
output.write_text("\n".join(html), encoding="utf-8")
print(f"Отчёт сохранён: {output}")

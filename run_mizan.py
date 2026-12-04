"""Read-only MIZAN runner with actionable, bounded audit reporting."""

import os
import sys

from mizan.code_quality import CodeQualityScanner
from mizan.semgrep_scanner import SemgrepScanner


_MAX_REPORTED_FINDINGS = 200


def _eslint_details(results):
    """Render ESLint JSON messages without dumping source snippets."""
    details = []
    for item in results:
        path = item.get("filePath", "<unknown file>")
        for issue in item.get("messages", []):
            location = ":".join(
                str(value) for value in (issue.get("line"), issue.get("column"))
                if value is not None
            )
            rule = issue.get("ruleId") or "eslint"
            severity = "error" if issue.get("severity") == 2 else "warning"
            suffix = f":{location}" if location else ""
            details.append(
                f"- **{severity}** {path}{suffix} — {rule}: "
                f"{issue.get('message', 'No message supplied.')}"
            )
    return details


def _sarif_details(results):
    """Render SARIF findings with rule, file and line; omit code snippets."""
    details = []
    for finding in results:
        rule = finding.get("ruleId") or "unknown-rule"
        message = finding.get("message", {}).get("text", "No message supplied.")
        locations = finding.get("locations") or []
        physical = (
            locations[0].get("physicalLocation", {})
            if locations else {}
        )
        artifact = physical.get("artifactLocation", {}).get("uri", "<unknown file>")
        region = physical.get("region", {})
        line = region.get("startLine")
        suffix = f":{line}" if line is not None else ""
        details.append(
            f"- {artifact}{suffix} — {rule}: {message}"
        )
    return details


def _append_findings(report_lines, title, details, total):
    report_lines.append(f"### {title} ({total})")
    if not details:
        report_lines.append(
            "- No structured finding details were returned; inspect scanner "
            "execution status and raw SARIF/JSON artifacts."
        )
        return
    shown = details[:_MAX_REPORTED_FINDINGS]
    report_lines.extend(shown)
    if len(details) > len(shown):
        report_lines.append(
            f"- Truncated: {len(details) - len(shown)} additional findings "
            "remain in the raw scanner artifact."
        )


def main():
    """Run the bundled scanners and publish bounded, actionable findings."""
    print("========================================")
    print("       ⚖️  نظام MIZAN Security للتحليل الشامل       ")
    print("========================================\n")

    report_lines = ["## ⚖️ تقرير MIZAN الآلي", ""]

    print("--- [1/2] فحص جودة الكود (JavaScript/TypeScript) ---")
    quality_success, quality_results = CodeQualityScanner(
        target_dir="."
    ).run_eslint()
    if quality_success:
        report_lines.append("✅ **جودة الكود:** لا توجد مشاكل.")
    else:
        report_lines.append("🚨 **جودة الكود:** توجد نتائج أو تعذر تشغيل الفحص.")
        quality_details = _eslint_details(quality_results)
        total_errors = sum(
            item.get("errorCount", 0) for item in quality_results
        )
        total_warnings = sum(
            item.get("warningCount", 0) for item in quality_results
        )
        _append_findings(
            report_lines, "تفاصيل ESLint",
            quality_details, total_errors + total_warnings
        )

    print("\n" + "-" * 40 + "\n")

    print("--- [2/2] فحص الأمان متعدد اللغات ---")
    security_scanner = SemgrepScanner(target_dir=".")
    security_success, security_results = security_scanner.run_semgrep()
    security_failures = list(getattr(security_scanner, "failures", []))
    if security_success:
        report_lines.append("✅ **الفحص الأمني:** لم تُرجع الأدوات نتائج.")
    elif not security_results:
        report_lines.append(
            "⚠️ **الفحص الأمني غير مكتمل:** تعذر تشغيل إحدى الأدوات أو "
            "التحقق من تقريرها؛ لا تُفسر هذه الحالة على أنها نتيجة نظيفة."
        )
    else:
        report_lines.append(
            f"🚨 **الفحص الأمني:** {len(security_results)} نتيجة "
            "تحتاج فرزاً ومراجعة."
        )
        _append_findings(
            report_lines, "تفاصيل Bandit / Semgrep",
            _sarif_details(security_results), len(security_results)
        )
        if security_failures:
            report_lines.append(
                "- **تغطية غير مكتملة:** تعذر إكمال " +
                "، ".join(security_failures) + "؛ النتائج لا تمثل فحصاً كاملاً."
            )

    report_lines.extend([
        "",
        "### تفسير الحالة",
        "- وجود نتيجة من أداة التحليل لا يثبت وحده وجود ثغرة قابلة للاستغلال.",
        "- لا تُصنّف النتائج كإنذارات كاذبة إلا بعد مراجعة المصدر والسياق.",
        "- هذا التقرير لا يغيّر سياسة CI: النتيجة تُنشر للمراجعة ولا تُخفى.",
    ])

    report_path = os.path.join(".", "mizan_report.md")
    with open(report_path, "w", encoding="utf-8") as report:
        report.write("\n".join(report_lines) + "\n")

    print(f"\nتم حفظ التقرير التفصيلي: {report_path}")
    if not quality_success or not security_success:
        print("🚨 توجد نتائج تحتاج مراجعة؛ راجع التقرير التفصيلي وملفات SARIF.")
    else:
        print("✅ لم تُرجع أدوات الفحص نتائج.")
    # Exit contract: findings are not clean; scanner execution failures are
    # incomplete. A report file is not proof that every scanner completed.
    scanner_failed = (
        (not quality_success and not quality_results)
        or bool(security_failures)
        or (not security_success and not security_results)
    )
    findings_present = bool(quality_results) or bool(security_results)
    if scanner_failed:
        sys.exit(2)
    if findings_present or not quality_success or not security_success:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()

import subprocess
import json
import os

class SemgrepScanner:
    """Optional multi-language bridge to Bandit/Semgrep when installed."""

    def __init__(self, target_dir="."):
        self.target_dir = target_dir
        self.failures = []

    def run_semgrep(self):
        print("🌍 [MIZAN] بدء الفحص الأمني متعدد اللغات...")
        self.failures = []
        bandit_success, bandit_results = self._run_bandit()
        semgrep_success, semgrep_results = self._run_semgrep_tool()
        if not bandit_success and not bandit_results:
            self.failures.append("Bandit")
        if not semgrep_success and not semgrep_results:
            self.failures.append("Semgrep")
        return (bandit_success and semgrep_success), (bandit_results + semgrep_results)

    def _run_bandit(self):
        report_path = os.path.abspath("bandit.sarif")
        target_root = os.path.abspath(self.target_dir)
        # Run from the target root so Bandit emits repository-relative
        # SARIF URIs. Prefix exclusions with ./ to match its discovered paths.
        excluded_paths = [
            "./" + name
            for name in (
                ".venv", "venv", "node_modules", "run_mizan.py",
                "tests/fixtures", "tests/rules/fixtures",
            )
        ]
        try:
            if os.path.exists(report_path):
                os.remove(report_path)
            result = subprocess.run(
                ["bandit", "-r", ".", "-f", "sarif", "-o", report_path,
                 "-q", "-x", ",".join(excluded_paths)],
                cwd=target_root, capture_output=True, text=True
            )
            if result.returncode not in (0, 1):
                # Preserve the actionable tool diagnostic without dumping
                # source snippets or command arguments into CI logs.
                detail = (result.stderr or "").strip()[-800:]
                suffix = f": {detail}" if detail else ""
                print(
                    f"❌ [MIZAN] فشل Bandit برمز {result.returncode}{suffix}"
                )
                return False, []
            if not os.path.isfile(report_path):
                print(
                    "❌ [MIZAN] لم يُنتج Bandit تقرير SARIF رغم انتهاء "
                    "الأمر برمز مقبول؛ التغطية غير مكتملة."
                )
                return False, []
            with open(report_path, "r", encoding="utf-8") as report:
                data = json.load(report)
            runs = data.get("runs", [])
            if not runs or not isinstance(runs[0].get("results"), list):
                print("❌ [MIZAN] تقرير Bandit غير مكتمل أو غير صالح.")
                return False, []
            findings = runs[0]["results"]
            if findings:
                print(f"🚨 [MIZAN] اكتشف Bandit {len(findings)} مشاكل/ثغرات في Python!")
                return False, findings
            if result.returncode != 0:
                print("❌ [MIZAN] انتهى Bandit برمز غير متوقع دون نتائج قابلة للتحقق.")
                return False, []
            print("✅ [MIZAN] لم يكتشف Bandit أي مشاكل في Python.")
            return True, []
        except Exception as e:
            print(f"❌ [MIZAN] خطأ في Bandit: {e}")
            return False, []

    def _run_semgrep_tool(self):
        report_path = "semgrep.sarif"
        try:
            subprocess.run(["semgrep", "--version"], capture_output=True, check=True)
        except Exception:
            print("⚠️ Semgrep غير متاح. تغطية الفحص غير مكتملة.")
            return False, []

        print("🔍 [MIZAN] جاري الفحص الشامل باستخدام Semgrep (جميع اللغات)...")
        try:
            if os.path.exists(report_path):
                os.remove(report_path)
            result = subprocess.run(
                ["semgrep", "scan", "--config=auto", "--sarif", "--output",
                 report_path, self.target_dir],
                capture_output=True, text=True
            )
            if result.returncode not in (0, 1) or not os.path.isfile(report_path):
                print("❌ [MIZAN] تعذر إكمال Semgrep؛ لا تُعد النتيجة نظيفة.")
                return False, []
            with open(report_path, "r", encoding="utf-8") as report:
                data = json.load(report)
            runs = data.get("runs", [])
            if not runs or not isinstance(runs[0].get("results"), list):
                print("❌ [MIZAN] تقرير Semgrep غير مكتمل أو غير صالح.")
                return False, []
            findings = runs[0]["results"]
            if findings:
                print(f"🚨 [MIZAN] اكتشف Semgrep {len(findings)} مشاكل/ثغرات في لغات متعددة!")
                return False, findings
            if result.returncode != 0:
                print("❌ [MIZAN] انتهى Semgrep برمز غير متوقع دون نتائج قابلة للتحقق.")
                return False, []
            print("✅ [MIZAN] لم يكتشف Semgrep أي مشاكل.")
            return True, []
        except Exception as e:
            print(f"❌ [MIZAN] خطأ في Semgrep: {e}")
            return False, []

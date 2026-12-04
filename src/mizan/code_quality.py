import subprocess
import json
import os
import sys

class CodeQualityScanner:
    """ESLint runner for repositories that ALREADY carry an ESLint config.

    Read-only policy (v0.8.2 review): MIZAN never writes into the scanned
    repository. The previous behaviour generated ``eslint.config.js`` in
    the target directory when missing — a silent mutation that contradicts
    the tool's core promise. Without a config, the scan is SKIPPED with a
    clear warning instead.
    """

    def __init__(self, target_dir="."):
        self.target_dir = target_dir

    def run_eslint(self):
        print("⚖️ [MIZAN] بدء فحص جودة الكود باستخدام ESLint...")

        # Read-only policy: never create config files inside the scanned
        # repository. If the project has no ESLint config, skip cleanly.
        eslint_config = os.path.join(self.target_dir, "eslint.config.js")
        if not os.path.exists(eslint_config):
            print(
                "⚠️ [MIZAN] لا يوجد eslint.config.js في المشروع المستهدف — "
                "تم تخطي فحص الجودة (سياسة القراءة فقط: لا تُنشأ ملفات إعداد)."
            )
            return False, []

        try:
            result = subprocess.run(
                ["npx", "eslint", ".", "--ext", ".js,.jsx,.ts,.tsx", "--format", "json"],
                cwd=self.target_dir,
                capture_output=True,
                text=True
            )
            
            # Exit 2 and above are tool/configuration failures, not clean scans.
            if result.returncode not in (0, 1):
                print(f"❌ [MIZAN] فشل تشغيل ESLint (exit {result.returncode}):\n{result.stderr}")
                return False, []
            if result.stderr and not result.stdout:
                print(f"❌ [MIZAN] خطأ في تشغيل ESLint:\n{result.stderr}")
                return False, []

            # Parse the report strictly; malformed output is incomplete.
            try:
                issues = json.loads(result.stdout) if result.stdout else []
            except (TypeError, json.JSONDecodeError) as exc:
                print(f"❌ [MIZAN] تقرير ESLint غير صالح: {type(exc).__name__}")
                return False, []
            if not isinstance(issues, list):
                print("❌ [MIZAN] تقرير ESLint لا يحتوي قائمة نتائج.")
                return False, []
            if result.returncode == 1 and not issues:
                print("❌ [MIZAN] انتهى ESLint برمز خطأ دون نتائج قابلة للتحقق.")
                return False, []
            total_errors = sum(item.get("errorCount", 0) for item in issues)
            total_warnings = sum(item.get("warningCount", 0) for item in issues)

            if total_errors > 0 or total_warnings > 0:
                print(f"🚨 [MIZAN] تم اكتشاف مشاكل في جودة الكود: {total_errors} أخطاء، {total_warnings} تحذيرات.")
                return False, issues
            else:
                print("✅ [MIZAN] الكود نظيف، لا توجد مشاكل في الجودة.")
                return True, issues

        except FileNotFoundError:
            print("❌ [MIZAN] خطأ: Node.js أو npx غير مثبت على هذا النظام.")
            return False, []
        except Exception as e:
            print(f"❌ [MIZAN] حدث خطأ غير متوقع: {e}")
            return False, []

if __name__ == "__main__":
    scanner = CodeQualityScanner(target_dir=".")
    success, results = scanner.run_eslint()
    if not success:
        sys.exit(1)

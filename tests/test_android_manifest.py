"""Golden AndroidManifest security-rule tests (5 positive / 5 negative)."""
import tempfile
import unittest
from pathlib import Path

from mizan.analyzer import analyze_file

ANDROID = "{http://schemas.android.com/apk/res/android}"


def _manifest(component: str, application_attrs: str = "") -> str:
    return (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        'package="com.example.app"><application ' + application_attrs + ">"
        + component + "</application></manifest>"
    )


class AndroidManifestRuleTests(unittest.TestCase):
    def _scan(self, xml: str):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "AndroidManifest.xml"
            path.write_text(xml, encoding="utf-8")
            return analyze_file(path, root)

    def test_positive_exported_activity_without_permission(self):
        xml = _manifest('<activity android:name=".ShareActivity" android:exported="true"/>')
        findings = self._scan(xml)
        self.assertEqual(1, len(findings))
        self.assertEqual("android-exported-component", findings[0]["rule"])

    def test_positive_exported_service_without_permission(self):
        xml = _manifest('<service android:name=".SyncService" android:exported="true"/>')
        self.assertEqual("android-exported-component", self._scan(xml)[0]["rule"])

    def test_positive_exported_receiver_without_permission(self):
        xml = _manifest('<receiver android:name=".BootReceiver" android:exported="true"/>')
        self.assertEqual("android-exported-component", self._scan(xml)[0]["rule"])

    def test_positive_exported_provider_without_permission(self):
        xml = _manifest('<provider android:name=".DataProvider" android:exported="true"/>')
        self.assertEqual("android-exported-component", self._scan(xml)[0]["rule"])

    def test_positive_alias_without_permission(self):
        xml = _manifest('<activity-alias android:name=".Alias" android:targetActivity=".Main" android:exported="true"/>')
        self.assertEqual("android-exported-component", self._scan(xml)[0]["rule"])

    def test_positive_debuggable_enabled(self):
        findings = self._scan(_manifest("", 'android:debuggable="true"'))
        self.assertIn("android-debuggable-enabled", {f["rule"] for f in findings})

    def test_positive_cleartext_traffic_enabled(self):
        findings = self._scan(_manifest("", 'android:usesCleartextTraffic="true"'))
        self.assertIn("android-cleartext-traffic-enabled", {f["rule"] for f in findings})

    def test_positive_backup_enabled(self):
        findings = self._scan(_manifest("", 'android:allowBackup="true"'))
        self.assertIn("android-backup-enabled", {f["rule"] for f in findings})

    def test_negative_debuggable_false(self):
        findings = self._scan(_manifest("", 'android:debuggable="false"'))
        self.assertNotIn("android-debuggable-enabled", {f["rule"] for f in findings})

    def test_negative_cleartext_traffic_false(self):
        findings = self._scan(_manifest("", 'android:usesCleartextTraffic="false"'))
        self.assertNotIn("android-cleartext-traffic-enabled", {f["rule"] for f in findings})

    def test_negative_backup_false(self):
        findings = self._scan(_manifest("", 'android:allowBackup="false"'))
        self.assertNotIn("android-backup-enabled", {f["rule"] for f in findings})

    def test_negative_exported_false(self):
        xml = _manifest('<activity android:name=".Main" android:exported="false"/>')
        self.assertEqual([], self._scan(xml))

    def test_negative_component_permission(self):
        xml = _manifest('<service android:name=".Sync" android:exported="true" android:permission="com.example.ACCESS"/>')
        self.assertEqual([], self._scan(xml))

    def test_negative_application_permission_inherited(self):
        xml = _manifest('<receiver android:name=".Events" android:exported="true"/>',
                        'android:permission="com.example.ACCESS"')
        self.assertEqual([], self._scan(xml))

    def test_negative_exported_implicit_is_not_guessed(self):
        xml = _manifest('<activity android:name=".Main"><intent-filter/></activity>')
        self.assertEqual([], self._scan(xml))

    def test_malformed_android_manifest_is_not_silently_clean(self):
        findings = self._scan("<manifest><application>")
        self.assertEqual("android-manifest-parse-error", findings[0]["rule"])
        self.assertEqual("warning", findings[0]["severity"])

    def test_oversized_android_manifest_is_not_silently_clean(self):
        findings = self._scan(" " * (2 * 1024 * 1024 + 1))
        self.assertEqual("android-manifest-too-large", findings[0]["rule"])

    def test_unrecognized_android_manifest_root_is_not_silently_clean(self):
        findings = self._scan("<resources/>")
        self.assertEqual("android-manifest-unrecognized-root", findings[0]["rule"])

    def test_negative_non_manifest_xml(self):
        xml = '<resources><string name="label">Public</string></resources>'
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "strings.xml"
            path.write_text(xml, encoding="utf-8")
            self.assertEqual([], analyze_file(path, root))


if __name__ == "__main__":
    unittest.main()

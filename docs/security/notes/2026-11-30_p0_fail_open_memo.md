# مسار P0 — إغلاق الفشل-الصامت المقاس من المراجعة الخارجية (مُقاس 2026-11-30)

الموجه التنفيذي: «نفذ — مسار P0». المنهجية: **التدقيق قبل الإصلاح، لا افتراضات**
— ادعاءات المراجعة الخارجية (2026-11-30) قُيست على الشجرة أولًا، وثلاثية
`eval` / `pull_request_target` / `continue-on-error` **غابت مقاسًا** عن كل
ملفات الـworkflow والـaction الخمسة، وعقود `RW-202/203/204/205` وعقد الـaction
ثبت أنها محروسونة باختبارات موجودة. **فقط الفجوات الثلاث التي أثبت القياس
وجودها هي التي أُصلحت** — ولا إصلاح لادعاء لم يتحقق.

## أ) الفجوات الثلاث المُتحقَق منها بالقياس

### 1) عقد خروج `vuln-scan` كان يقرأ التحقق الجزئي «نظيفًا»

- الموضع: `src/mizan/scan.py`. القياس قبل الإصلاح: exit 0 يُعاد حتى مع
  `osv_errors` / `osv_unchecked` / `unresolved_dependencies` — تحقق جزئي
  يُقرأ «completed, no findings»، مخالفًا نص العقد الموثق في
  `action/action.yml` نفسه.
- العقد الموحد المقاس بعد الإصلاح: **0** = اكتمل التحقق ونظيف (كل معلنة
  مُتحققة فعلاً)، **1** = نتائج حقيقية (تفوق عدم-الاكتمال بعقيدة full-scan،
  والحالة تبقى في JSON وخصائص SARIF)، **2** = غير مكتمل (فشل تحقق OSV أو
  offline cache miss أو نسخة غير قابلة للحل) — فشل المسح لا يُقرأ أبدًا
  «لا ثغرات»، والـaction يفشل بصوت عالٍ عبر فرع `RC >= 2` القائم (RW-205).
- القياس الحي على المستودع نفسه بعد التثبيت: `mizan vuln-scan .` ⇒ **exit 0،
  scan_state: completed، صفر نتائج، صفر incomplete** (أُعيد قياسه في جلسة
  2026-12-01 نفس القيم).

### 2) SARIF كان يخفي حالة عدم-الاكتمال كليًا

- الموضع: `src/mizan/sarif.py`. مستهلك يعدّ `results` فقط كان يرى «0 ثغرات»
  على مسح غير مُتحقَّق — الوثيقة وحدها لا تكفي للحكم.
- الإصلاح: خصائص run-level جديدة في PropertyBag صالح مخططيًا (`scan_state`:
  completed/incomplete + `incomplete_sources` + عدّادات
  osv_errors/osv_unchecked/unresolved) — فوثيقة SARIF وحدها لم تعد تُقرأ
  نظيفة على مسح جزئي، وعدّاد الـaction على `results` يبقى صحيحًا.

### 3) GitGuardian كان ينهي بخط `|| true` — الأسرار المكتشفة وظيفة خضراء

- الموضع: `.github/workflows/mizan-scan.yml`. القياس قبل الإصلاح: خطوة
  secret-scan كانت تنتهي بـ`|| true` — ggshield exit 1 (أسرار مُكتشفة)
  يتحول إلى وظيفة خضراء، و`ggshield-results.json` لا يُرفع أبدًا.
- الإصلاح: عقد ggshield صريح — 0 نظيف مُتحقق، 1 أسرار مكتشفة ⇒ رفع
  `ggshield-results` كـartifact + `::error` + فشل الوظيفة، ≥2 فشل تنفيذ ⇒
  `::error` + فشل — ومدخلات `gh pr comment` تمر عبر env لا نص السكربت
  (R7 defense-in-depth).

## ب) إغلاق جامع incomplete_sources واحد (P0-1)

المنطق كان مكررًا في ثلاثة مواقع (`scan --gate`، `full-scan --gate`،
`full-scan report-only`) — خطر انحراف العقد بين المسارات. الآن جامع واحد
`_collect_incomplete_sources` في `src/mizan/cli.py` يخدم الأشكال الثلاثة
(nested dependencies/analysis وtop-level) بنفس الأسماء: scanners_failed و
osv وosv-offline وdeps-unresolved وgo-sum-candidates وcustom-rules، وسلوك
v0.11.0 محفوظ باختباراته.

## ج) الإصلاح كشف تبعية المشروع نفسه غير المُتحققة — عقيدة لا تهرب

أول دفع بعد العقد خضّل CI بصدق («MIZAN Security Scan» أحمر لأن
`vuln-scan` للمستودع نفسه أعاد exit 2). القياس أسمى السبب لا خمّنه:
`PyYAML>=6.0.4` في `pyproject.toml` إعلان نطاقي لا يمكن التحقق منه على OSV
إطلاقًا (`version_source: manifest-range-unresolved`) — بالضبط شكل الـfail-open
الذي يرفض العقد الجديد شهادته. العلاج بعقيدة المشروع الموثقة (الموجة 7.x:
lockfiles أولًا وإصدارات دقيقة) لا بتخفيف العقد: **تثبيت `PyYAML==6.0.4`**
(النسخة المركبة والمُتحققة فعلاً). القياس بعد التثبيت على الشبكة الحية:
exit 0 وscan_state=completed وصفر incomplete — فحص المشروع لنفسه اكتمل
تحقيقه أول مرة بعقد الخروج الجديد؛ وfull-scan يبقى exit-2
(deps-unresolved من ملفات manifest أخرى) بعقده الدائم الصادق.

## د) الحرس الاختباري — يحرس الملف المشحون لا نسخة منزلة

20 اختبارًا جديدًا في `tests/test_p0_fail_open_guards.py` (نمط
test_rw2_hardening): عقد خروج vuln-scan بخمس حالات (خطأ OSV جزئي، offline
miss، نسخ غير محلولة، تفوق النتائج، نظيف مكتمل) + انقطاع كلي محفوظ؛ رؤية
الحالة في SARIF بأربع حالات مع بقاء شكل المخطط؛ الجامع الموحد بالشكلين +
سلوك report-only؛ وحرس الـworkflows بتحليل YAML الحقيقي للملف المشحون:
صفر `eval`، صفر `|| true` بجوار ماسح/رفع، فرعا فشل ggshield موجودان، رفع
النتائج موجود، مدخلات PR عبر env، وصفر `pull_request_target`. المجموعة
**1069 → 1089 أخضر** (pytest وunittest discover بالتوازي: 1089/1089) وعدّاد
README المُلزام مُحدّث.

## هـ) خريطة الشيفرة إلى الوثيقة (doc_code_map)

| عنصر | موثق هنا |
|---|---|
| `src/mizan/scan.py` | هذه المذكرة (الفجوة 1 والعقد الموحد) |
| `src/mizan/sarif.py` | هذه المذكرة (الفجوة 2) |
| `src/mizan/cli.py` | هذه المذكرة (الجامع الموحد — قسم ب) |
| `pyproject.toml` | هذه المذكرة (تثبيت PyYAML — قسم ج) |
| `tests/test_p0_fail_open_guards.py` | هذه المذكرة (قسم د) |
| `.github/workflows/mizan-scan.yml` | هذه المذكرة (الفجوة 3) |
| `action/action.yml` | هذه المذكرة (فرع RC >= 2 — RW-205) |
| CHANGELOG 0.17.0-dev قسم P0 | هذه المذكرة (القياسات المسجلة) |

## و) إعادة الإنتاج

```bash
mizan vuln-scan .            # exit 0 — scan_state: completed، صفر incomplete
mizan scan . --gate --baseline .mizan/baseline.json   # exit 0 — decision: pass
mizan doc-scan .             # exit 0 — التركيبة المقفلة كما هي
mizan full-scan . --gate critical,high                # exit 2 — decision: incomplete، incomplete_sources: [deps-unresolved]
python3 -m pytest tests/test_p0_fail_open_guards.py -q # 20 اختبارًا
```

كل شيء بلا توكن؛ القياس الحي للمستودع نفسه يتطلب الشبكة لتحقق OSV.

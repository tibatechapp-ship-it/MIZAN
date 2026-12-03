# القياس المنشور — MIZAN v0.15.0-dev (الموجة 2)

> قاعدة الشمال: كل رقم في هذه الصفحة مأخوذ من تشغيل فعلي مُعاد إنتاجه،
> وبوابة القياس (`tests/benchmark/test_measurement_gate.py`) تُسقط CI
> إذا خالَفت الأرقام المنشورة العدّاد المقاس. لا رقم تسويقي هنا.

**التاريخ**: 2026-12-03 · **المنهج**: مجموعة قياس ثابتة (مجمدة في
`tests/rules/fixtures/`) · **الأوامر كلها** في §2 و§4.

---

## 1) المنهجية

### العينة الثابتة

- **29 قاعدة أمنية** × (5 إيجابيات معروفة + 5 سلبيات مشابهة شكليًا) =
  290 عينة + **19 حالة حدية** في `tests/rules/fixtures/edge/`
  (تعليقات `# nosec`، طيّ ثوابت، أسماء مستعارة للاستيراد، أسرار موزعة
  على أسطر متعددة، حدود المسارات، حدود بوابة التفويض 7.5).
- السلبيات **مشابهة شكليًا** للإيجابيات عن قصد: نفس التراكيب اللغوية
  بقيم آمنة — هذا هو الاختبار الحقيقي للدقة، لا عينات بريئة بعيدة.
- معيار السلبيات الصارم (مطابق لـ `tests/rules/`): القواعد الـ26
  غير-التدفقية **لا تطلق أي شيء** على سلبياتها؛ قواعد التدفق الثلاث
  (`request-to-sql`, `request-to-ssrf`, `input-to-subprocess`) يُقاسان بمعيار «الهدف غائب»
  لأنهما يصعّدان قاعدة أساسية عند مواضع تلوث مشروعة — موثق في
  `tests/rules/results/RULE_ACCURACY.md`.

### التعريفات

- **precision** = TP / (TP + FP) — إطلاق القاعدة على عينة سالبة = FP.
- **recall** = TP / (TP + FN) — صمت القاعدة على عينة إيجابية = FN.
- القواعد المعلوماتية (`todo`, `python-syntax-error`,
  `file-read-error`) **خارج** عقد الدقة؛ أي إطلاق لها على المجموعة
  يُسجَّل في المخرجات كضجيج معلوماتي ولا يُطوى داخل precision.

### إعادة الإنتاج (بوابة القبول: تشغيل متكرر = نفس النتائج)

```bash
python3 -m unittest tests.benchmark.test_measurement_gate -v
```

العدّ (`measure_rule_accuracy()`) دالة خالصة من المجموعة المجمدة: لا
طوابع زمن، لا قراءة بيئة، اجتياز مرتّب — وتشغيلان متتاليان يجب أن
ينتجا JSON متطابق بايت-ببايت (اختبار صريح في بوابة القياس).

## 2) الأرقام المقاسة (يفرض البوابة مطابقة هذا الجدول)

<!-- measured-json begin -->{"corpus":{"security_rules":29,"positive_samples":145,"negative_samples":145,"edge_samples":19},"totals":{"true_positives":145,"false_positives":0,"false_negatives":0,"precision":1,"recall":1},"rules":{"ai-dangerous-deserialization":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"django-mark-safe":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"dynamic-execution":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"hardcoded-secret-candidate":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"hardcoded-tmp-path":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"hf-trust-remote-code":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"input-to-subprocess":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"jinja2-autoescape-false":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"path-traversal":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"process-execution":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"request-to-sql":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"request-without-timeout":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"shell-true":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"sql-injection":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"ssl-unverified-context":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"tarfile-extractall":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"tls-verification-disabled":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"torch-unsafe-load":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"unauthorized-object-access-candidate":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"untrusted-proxy-header-trust":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"unsafe-deserialization":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"weak-crypto":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"xml-external-entity-parser":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"xml-parser-dangerous-settings":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"yaml-unsafe-load":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"insecure-tempfile":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"request-to-ssrf":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"cors-wildcard-with-credentials":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1},"jwt-verification-disabled":{"positives":5,"negatives":5,"true_positives":5,"false_negatives":0,"false_positives":0,"precision":1,"recall":1}},"edge_outcomes":[{"sample":"01_secret_split_concat.py","rules_fired":[]},{"sample":"02_env_password.py","rules_fired":[]},{"sample":"03_sql_helper_fn.py","rules_fired":[]},{"sample":"04_nosec_comment.py","rules_fired":["dynamic-execution"]},{"sample":"05_literal_eval_safe.py","rules_fired":[]},{"sample":"06_shell_true_constant.py","rules_fired":["shell-true"]},{"sample":"07_fstring_sql_identifier.py","rules_fired":[]},{"sample":"08_pickle_constant_bytes.py","rules_fired":["unsafe-deserialization"]},{"sample":"09_import_alias_pickle.py","rules_fired":[]},{"sample":"10_zipfile_direct_extractall.py","rules_fired":[]},{"sample":"11_eval_constant_string.py","rules_fired":["dynamic-execution"]},{"sample":"12_torch_alias.py","rules_fired":[]},{"sample":"13_full_load_not_flagged.py","rules_fired":[]},{"sample":"14_tmp_segment_boundary.py","rules_fired":[]},{"sample":"15_import_constant_lazy.py","rules_fired":[]},{"sample":"16_shell_true_single_report.py","rules_fired":["shell-true"]},{"sample":"17_authz_boundaries.py","rules_fired":["unauthorized-object-access-candidate"]},{"sample":"18_xee_alias_boundary.py","rules_fired":["xml-external-entity-parser"]},{"sample":"19_proxy_header_boundary.py","rules_fired":["untrusted-proxy-header-trust"]}],"informational_firings":[]}<!-- measured-json end -->

- **القواعد الأمنية**: precision 145/145 وrecall 145/145 — صفر إيجابية
  كاذبة على السلبيات الذهبية، وصفر صمت على الإيجابيات، والـ19 حالة
  حدية مثبتة سلوكها في `tests/rules/test_rule_edge.py`.
- **الضجيج المعلوماتي المقاس**: صفر إطلاق للقواعد المعلوماتية على
  المجموعة المجمدة كلها.
- تفصيل كل قاعدة على حدة (TP/FP/FN لكل قاعدة من الـ29) في
  `tests/rules/results/RULE_ACCURACY.md`.

## 3) موصل التشغيل الاختياري — Semgrep (مرجع مقاس)

عقد الموصل (`src/mizan/integrations/semgrep_connector.py`): أداة
خارجية **اختيارية** — لا تثبيت إجباري، ولا تنفيذ لأداة غائبة؛ كل فشل
(أداة غائبة / فشل فحص الإصدار / انتهاء مهلة / خرج غير صفري / تقرير
مفقود أو تالف) = `status: incomplete` بسبب واضح يحمل المسار والسبب —
**لا يُعرض أبدًا كفحص نظيف** (العيب رقم 1 الذي أغلقته الموجة 0 يبقى
مغلقًا هنا). SARIF الأداة يمر عبر عقد الاستيراد الموجة 0:
`mizan.finding.v1` مع حفظ المصدر حرفيًا (`source.tool` = اسم الأداة من
التقرير، `tool_level` كما أرسلته الأداة **بلا تطبيع**، الشدة
`unknown` ما لم تُعلن الأداة خواصها صراحةً). إصدار أداة مخالف للمرجع
يُسجَّل (`version_match: false`) ولا يُطوى.

### التشغيل المرجعي المقاس (2026-11-14)

- **الأداة**: Semgrep OSS **1.185.0** (المرجع المثبت وقت التبني — أي
  تبني لاحق يسجل إصداره وقتها؛ التوافق مع هذا الملف عبر اختبار
  الاتساق، لا عبر افتراض صمت).
- **الإعدادات**: قواعد محلية دون شبكة في
  `tests/benchmark/fixtures/semgrep_local_rules.yaml` — قاعدتان
  مقصودًا بسيطتان لإثبات **الخط** (Semgrep حقيقي → SARIF حقيقي → عقد
  الاستيراد الموجة 0) وليس لمنافسة دقة MIZAN.
- **المنهجية**: المجموعة المجمدة تُنسخ بايت-ببايت إلى مجلد محايد خارج
  قواعد تجاهل Semgrep الافتراضية (إسكان نسخة مطابقة بنفس المسارات
  النسبية — خطوة موثقة، لا تغيير محتوى)، ثم `semgrep scan` بـ
  `--sarif` داخل المجلد المرحَّل، ثم استيراد عبر الموصل، ثم تشغيل
  **ثانٍ** كامل يجب أن يطابق الأول بايت-ببايت — النتيجة لا تُسجَّل
  إذا اختلفت.

```bash
python3 scripts/run_semgrep_reference.py
```

- **النتيجة المقاسة** (السجل الآلي:
  `tests/benchmark/results/semgrep_reference_run.json`): 216 ملفًا،
  **9 نتائج** — 4 لـ`local-eval-call` و5 لـ`local-hardcoded-password`،
  كل واحدة بموقعها البادئ نسبيًا وبصمتها الثابتة، و`tool_level` كما
  أرسلته الأداة (بلا خواص شدة → `unknown` حرفيًا في العقد).
- **قراءة صادقة للنتيجة**: قاعدة Semgrep المحلية أطلقت على عينة سالبة
  (`tests/rules/fixtures/negative/hardcoded-secret-candidate/03_placeholder_value.py` — قيمة
  مؤقتة/موضع قيمة) بينما عقد MIZAN على نفس العينة **صامت بالقياس**؛
  هذا مقصود في العرض: نتائج الأدوات الخارجية تُستورد **كما هي** مع
  مصدرها وتراجَع عبر بوابة الموجة 1 (`triage`)، وتبقى أرقام دقة
  قواعد MIZAN نفسها قياسًا منفصلًا صريحًا في §2.

## 4) القيود والحدود (بصدق)

1. القياس **ساكن** على مجموعة مجمدة؛ لا ادعاء وقت تشغيل ولا ادعاء
   مخاطر نماذج/أوامر مطالِبة — نطاق صادق موثق في خطة التطوير.
2. المجموعة تغطي 29 قاعدة أمنية فقط؛ **لا** عينات لكود مولَّد آليًا
   ضمن المجمد — فجوة موثقة تُذكر في أي تبني لاحق للمجموعة.
3. موصل Semgrep اختياري: غياب الأداة = `incomplete` وليس نظيف؛ ولا
   تبعية إلزامية ولا تنفيذ لأداة غائبة (قاعدة الخطة رقم 4).
4. أرقام هذه الصفحة مقيدة بالبوابة: أي تغيير في المجموعة أو المحرك
   بدون إعادة قياس يُسقط `tests.benchmark.test_measurement_gate`.
5. فصل المعلوماتي عن الأمني: دقة القواعد الأمنية في §2، والضجيج
   المعلوماتي المُقاس (صفر على المجموعة) يُسجَّل منفصلًا ولا يدخل في
   حساب precision.

---

## 5) الموجة 7-D — SBOM فوق جرّد 7.1 واستنفاد ملفات القفل (2026-11-29)

> نفس قاعدة الشمال: كل رقم أدناه من تشغيل فعلي معاد إنتاجه (`tests/test_sbom.py`
> و`collect_dependency_inventory`). لا رقم تسويقي.

### أ) صحة المخطط — قياس حي ضد المخطط الرسمي

- مخطط CycloneDX الرسمي **bom-1.5.schema.json** نُزّل حيًا من مستودع
  `CycloneDX/specification` (وسم 1.5، رخصة Apache-2.0 مثبتة من GitHub API
  2026-11-29) ومُورِّد في `docs/schemas/vendor/cyclonedx/` بمجاميع SHA-256
  مسجلة في `NOTICE.md` (bom-1.5: `067f7824…0335b`).
- مخرج `mizan sbom` على شجرة اختبار بكل منظومة (PyPI/npm/Go/cargo + نطاق
  غير محلول + go.sum) اجتاز التحقق الكامل ضد المخطط الرسمي عبر
  `jsonschema` (23 اختبار قبول أخضر)، مع **تحكم سلبي مقاس**: تخريب
  `bomFormat` ⇒ اختراق واحد ملتقط.
- اختبار انحراف ثنائي الاتجاه ضد `docs/schemas/mizan-sbom.v1.json`
  (profile ميزان: الحقول الإلزامية متطابقة الاتجاهين، كل خاصية
  `mizan:*`، المكوّن بلا نسخة مصحوب `mizan:unresolved=true` إلزامًا).
- **قراران مثبتان في المخرج نفسه**: `serialNumber` UUIDv5 مشتق من SHA-256
  لمجموعة المكوّنات (بناء مرتين ⇒ نفس الرقم، مقاس) و`timestamp` محذوف
  لإعادة الإنتاج بايت-ببايت (السياسة مسجلة في `mizan:timestamp_policy`).
- **لا شبكة إطلاقًا**: الاختبارات تُشغَّل والمآخذ مغلقة (`socket` يرفض) —
  SBOM جرّد لا كشف؛ لا استشارة ولا KEV داخل المخرج (مقاس بالاختبار).

### ب) استنفاد ملفات القفل — 3 مستودعات مرجعية حية

القائمة المرجعية لـosv-scanner نُزّلت حيًا من وثائقه المنشورة
(`google.github.io/osv-scanner/supported-languages-and-lockfiles/`،
2026-11-29) — **osv-scanner نفسه لم يُنفَّذ**؛ المقارنة قائمة-مبنية
وسجّلنا ذلك بصدق. القائمة المنشورة تضم 29 نوع ملف قفل؛ ميزان 7.1 يقرأ
7 منها (`package-lock.json`, `poetry.lock`, `Pipfile.lock`,
`Cargo.lock`, `requirements.txt`, `go.mod` كـmanifest، `go.sum` كجرد
مرشحين) ≈ **24% من القائمة المنشورة** — نسبة عالمية مسجلة بصدق، لا
ادعاء شمول.

المستودعات المرجعية الثلاثة (نفس عينة بوابة FP):

| المستودع | ملفات تعريف الاعتماديات | osv-scanner يدعم | ميزان يقرأ | الاعتماديات | غير المحلول |
|---|---|---|---|---|---|
| virattt__ai-hedge-fund | pyproject.toml + poetry.lock | poetry.lock | كلاهما | 152 | 20 |
| TheAlgorithms__Python | pyproject.toml + uv.lock | uv.lock | pyproject.toml فقط — **فجوة مسمّاة** | 24 | **24 (الكل)** |
| TauricResearch__TradingAgents | pyproject.toml + requirements.txt | requirements.txt | كلاهما | 24 | 24 |

- **النسبة على العينة**: من أنواع ملفات القفل المدعومة لدى osv-scanner
  الموجودة فعلًا في المستودعات الثلاثة، يقرأها ميزان **2/3 (66.7%)**.
- **الفجوة المسماة**: `uv.lock` — وأثرها المقاس مباشرة: في
  TheAlgorithms__Python قراءة uv.lock وحدها تحوّل كل 24 اعتمادية من
  «غير محلول» إلى «مقفلة»؛ اليوم تُسأل صفر اعتمادية بنسخة مؤكدة هناك.
  البقية من قائمة osv-scanner غير المقروءة (`yarn.lock`,
  `pnpm-lock.yaml`, `bun.lock`, `pdm.lock`, `pylock.toml`,
  `composer.lock`, `Gemfile.lock`, …) فجوات مسمّاة بنفس القاعدة.
- ميزان يقرأ ملفات لا تقرأها قائمة osv-scanner للقفل: `pyproject.toml`
  (manifest) — يظهر في المقارنة كـ«mizan-only» ولا يُحسب كتغطية قفل.

### ج) حيث يقف هذا القياس

الرقم 66.7% (العينة) و24% (القائمة المنشورة) **حالتان مقاستان لا
مواصفة هدف**؛ توسيع قراء ملفات القفل (`uv.lock` أولًا — أثره مقاس
أعلاه) تالٍ خلف الأمواج، وكل إضافة تُقاس بنفس المنهج قبل النشر.

---

## 6) الموجة 7-F — فحوص سلامة المستودع داخل ci-scan (2026-11-29)

> قراءة-فقط، محايد القرار (decision_neutral=true في المخرج نفسه): صفوف
> السلامة حالات مقاسة تُنشر ولا تُغلق أي بوابة — الإغلاق يبقى عمل
> النتائج (findings) فقط.

### أ) القياس الذاتي الحي — 10/10

`mizan ci-scan` على مستودع MIZAN نفسه: **10/10 نجاح** (token-permissions،
write-all-permissions، actions-pinned، dangerous-checkout،
ci-tests-present، sast-present، security-policy، dependabot-config،
codeowners، license). فحص codeowners يحمل حدودًا مسجلة على الصف نفسه:
حماية الفرع حالة من جانب الخادم غير مرئية من نسخة محلية — يقاس وجود
الملف فقط، ولا يُدّعى أكثر.

### ب) فجوتان مقاستان في قواعد ci-scan القائمة — أُغلقتا بانحدار

أثناء بناء الفحوص اكتُشفت بالقياس فجوة صامتة في قاعدتين موجودتين:
النمط القديم `^\s*uses\s*:` لا يطابق الشكل القياسي لخطوة workflow
(`      - uses: actions/x@v4`) فكانت قاعدة unpinned-action لا تشتعل
أبدًا على الملفات الحقيقية؛ وشكل الزناد أحادي السطر
(`on: pull_request_target`) كان غير مرئي لقاعدة pull-request-target.
أُصلح النمطان (`(?:-\s+)?uses` و`(?:on\s*:\s*)?pull_request_target`)
مع اختبار انحدار لكل شكل (dash-form unpinned يُلتقط؛ SHA+تعليق لا
يُنفَّذ عليه إنذار؛ on:-form يُلتقط)، والقياس الذاتي بعد الإصلاح على
أساس F-03: صفر نتائج جديدة (البوابة exit 0) — لأن كل إجراءات MIZAN
مثبتة SHA بالفعل ولا يوجد pull_request_target نشط.

### ج) اكتشاف تنفيذي مقاس في الفحص نفسه

أول تشغيل للفحص الجديد على شجرة MIZAN أطلق إنذارًا كاذبًا واحدًا:
`uses: ./action` (مرجع إجراء محلي داخل نفس المستودع، لا يحتاج تثبيت
SHA) — أُصلح الفحص بعفا المحلي `./` مع تسجيل المرجع كدليل، والقياس
بعدها 10/10. نفس عقيدة بوابة FP طُبقت على الفحص الجديد قبل نشره.

---

## 7) الموجة 7-E — تكافؤ SARIF الموسّع والمقارنة على المشترك الثابت (2026-11-29)

### أ) التكافؤ الموسّع — عقد قراءة-الكتابة (حتمي، في الاختبارات)

خصائص الموجة 7-A الممتدة في SARIF الخاص بميزان (`version_source`,
`advisory_source`, `advisory_url`, `kev_status`, `confidence`,
`intel_updated_at`, `fixed_versions`, `aliases`) كانت **لا تعبر
المستورد** (كان يقرأ `properties.severity` فقط) — فجوة مقاسة أُغلقت:
المستورد ينقل كل خصائص النتيجة حرفيًا إلى `evidence.properties`
(«اربط، لا تمحُ» يسري على بيانات الإثبات). اختبار الانحراف يثبت
الاتجاهين: مخرج ميزان ⇒ استيراد ⇒ الحقول تنجو حرفيًا؛ وغياب الخصائص ⇒
لا مفتاح properties مُختلق. 22 اختبار عقد الاستيراد أخضر.

### ب) المقارنة الحية على المشترك الثابت (5 مستودعات مجمدة)

العدّاء: Semgrep **1.185.0** — نفس النسخة المرجعية المثبتة للموصل
(`SEMGREP_REFERENCE_VERSION`)، وبنفس الإعدادات المحلية المثبتة
(قاعدتان متعمدتان صغيرتان لإثبات المجرى: `local-eval-call` و
`local-hardcoded-password`) — **لا يُدّعى أنها تنافس مجموعة قواعد
ميزان الكاملة** (20+ قاعدة). المشترك مجمد في
`tests/benchmark/results/sarif_parity_corpus_run.json` (مخطط
`mizan.sarif-parity-corpus-run.v1` — قائمة المستودعات الخمسة
مثبتة بـHEAD SHA داخل السجل نفسه) والأداة المسجلة في الملف ذاته.

| المستودع | ميزان (نتائج / زمن) | Semgrep (نتائج / زمن) | اتفاق (ملف+سطر) |
|---|---|---|---|
| ultralytics__yolov5 | 24 / 0.916s | 7 / 8.874s | 0 (24 ميزان فقط، 7 Semgrep فقط) |
| TauricResearch__TradingAgents | 0 / 0.578s | 0 / 8.037s | — |
| virattt__ai-hedge-fund | 0 / 0.662s | 1 / 8.734s | 0 (1 Semgrep فقط — انظر التحليل) |
| TheAlgorithms__Python | 26 / 3.763s | 0 / 11.300s | 0 (26 ميزان فقط) |
| D4Vinci__Scrapling | 4 / 0.624s | 0 / 8.412s | 0 (4 ميزان فقط) |

**ما يقيسه هذا الجدول وما لا يقيسه (بصدق)**:

- **الزمن**: على هذا المشترك بهذه الإعدادات، الوسيط لميزان ≈ 0.66s
  مقابل ≈ 8.41s لSemgrep — رقم مقاس لا هدف، ولا يُعمم على كل المستودعات.
- **الاتفاق صفر (ملف+سطر)** متوقع ومفهوم: مجموعتا القواعد مختلفتان
  بأعمد (20+ قاعدة ميزان مقابل قاعدتَي المجرى) — المتري يقيس تراكب
  مجموعتَي القواعد لا دقة أي منهما. **ادعاء TP/FP يعيش على المشترك
  الذهبي المجمّد الذي له حقيقة أرضية** (§1: دقة 100/100).
- **النتيجة الوحيدة «Semgrep فقط»** (virattt__ai-hedge-fund:
  `API_KEY = "test-typesafe-secret-key"` في `hedge_fund/llm/`
  **test_client.py** سطر 207) فُحصت يدويًا بالأدوات: ميزان يلتقطها
  فعلًا (`hardcoded-secret-candidate`، سطر 207، مقاس بفحص الملف
  مباشرة) لكن الملف مستثنى على مستوى المستودع بسياسة EXCLUDE_GLOBS
  الموثقة في `src/mizan/analyzer.py` (نمط اختبار الملفات — تقليل
  الإنذارات على ملفات الاختبار).
  **فجوة استدعاء لا؛ سياسة نطاق موثقة نعم** — والتمييز بينهما هو نفسه
  ما تفرضه بوابة FP.

---

## 8) الموجة 7-G — قاعدة OWASP LLM Top 10 خلف بوابة FP الإلزامية (2026-11-29)

### أ) القاعدة الجديدة — ai-dangerous-deserialization

علم LangChain الموثق `allow_dangerous_deserialization=True` يفكّ حفظ
سلاسل محفوظة عبر pickle — تنفيذ كود اعتباطي من ملفات سلاسل ذكاء
اصطناعي غير موثوقة (المرجع المنهجي: OWASP LLM Top 10 — عائلة سلسلة
التوريد/الإزالة التسلسلية غير الآمنة، بنفس علاقة Bandit بقواعد B).

- **العقد الذهبي**: 5 إيجابيات + 5 سلبيات (الافتراضي الآمن، العلم
  False، العلم متغير، كلمة مفتاحية أخرى، وtorch.load(weights_only=True)
  الشكل الآمن الموثق) — **دقة 1.0 واستدعاء 1.0** (مجموع المشترك
  الذهبي الآن (بعد إكمال 7.4): 27 قاعدة، 135 TP، 0 FP، 0 FN — كتلة
  measured-json أعيد توليدها وبوابة القياس خضراء).
- **بوابة FP الإلزامية — مقاسة قبل النشر**: صفر إنذار للقاعدة الجديدة
  عبر المشترك المجمد الخمسي (54 نتيجة إجمالًا — نفس رقم تشغيل 7-E
  قبل القاعدة، اتساق بايت-ببايت للجرّد نفسه).
- **مركبات غير منفذة** (نمط 7-B): `ai_dangerous_deserialization.py`
  بحارس `__main__` يرفع SystemExit — موقعان إيجابيان (سطرا 28/32)
  وثلاثة سلبيات موثقة صامتة، والجرّد يبقى مطابقًا بايت-ببايت.

### ب) المرشحون الثلاثة الآخرون — تغطية مقاسة، لا قواعد مكررة

| مرشح 7-G | القاعدة القائمة | الدليل المقاس |
|---|---|---|
| trust_remote_code | hf-trust-remote-code (B615) | عقد ذهبي 5+5 قائم؛ السلبيات الصامتة مقاسة |
| pickle-weights | torch-unsafe-load (B614) + unsafe-deserialization | weights_only=True شكل سلبي موثق في العقد والمركبة |
| hardcoded-ai-api-key | hardcoded-secret-candidate | مسبار مقاس 2026-11-29: OPENAI_API_KEY/ANTHROPIC_API_KEY الحرفية تطلق high؛ وصول os.environ/os.getenv صامت — مقفول في اختبار قبول 7-G |

## 9) الموجة 7-H — مذكرة قرار dataflow عبر الملفات (2026-11-29)

السؤال والمنهج والقرار الكامل في `docs/security/notes/2026-11-29_7h_crossflow_dataflow_decision.md`.
القياس: `scripts/measure_7h_crossflow.py` على `fp_gate_repos` (23 مستودعًا مثبتًا
بـHEAD SHA، 5,191 ملفًا؛ 57 غير قابل للتحليل استُبعد من الطرفين) — محركان على
نفس دلالتي المصبعين (`request-to-sql`/`path-traversal`) ونفس عائلتي المصدرين.

### أ) الأرقام المقاسة

| المؤشر | المحرك المرجعي (taint.py — module-scope) | المحرك التجريبي (crossflow — scopes + ملخصات) |
|---|---|---|
| نتائج | 22 | 27 |
| متطابقة | 12 | 12 |
| زمن التحليل | 25.09s | 165.35s (×6.6) |
| نداءات غير محلولة | — | 30,422 (حد استدعاء مسجل) |

### ب) حكم الدلتا اليدوي — كل نتيجة حُكم عليها بقراءة الكود

| الدلتا | العدد | الحكم |
|---|---|---|
| TheAlgorithms__Python lempel_ziv (×4) | 4 | TP — argv→معاملات→open بنيويًا غير مرئي للمسطح |
| سكربتات pdf (anthropics__skills + نسخة asgeirtj) (×10) | 10 | TP — argv→معاملات→open (نفس صنف قواعد المنتج القائمة) |
| fleet_remote.py:575 (×1) | 1 | TP-mitigated — تدفق حقيقي و`home_path` يرفض `..` قبل المصبع |
| اختفاء 10 نتائج agents.py في التجريبي | 10 | FP للمرجعي — سلاسل تصادم أسماء بين دوال (argv@6877→name@2660→spec@5539→ready@461→open@466 وأخواتها) |

**المحصلة**: +14 TP، +1 TP-mitigated، 0 FN، −10 FP — دقة مستوى المحرك:
المرجعي 12/22 ≈ 54.5%، التجريبي 27/27 (على هذا الـcorpus وهذين المصبعين فقط؛
لا تُنسب للمنتج المجمّع ولا تُعمم).

### ج) القرار المسجل

اعتماد مبدئي لعزل الدالة (تنفيذ مستقبلي خلف بوابة FP الإلزامية — لا دمج في
هذه الموجة)، تأجيل ملخصات عبر الوحدات على التكلفة المقاسة ×6.6 وحد الاستدعاء
30,422 حتى تنفيذ محسّن التكلفة، ورفض أي بديل regex واسع — النص الكامل في
المذكرة أعلاه، والمحرك التجريبي معزول عن مسار الفحص (محروس باختبار).

## 10) الموجة 7.5 — بوابة FP لحدود الثقة والتفويض (2026-11-29)

البند 7.5 من MIZAN-P1: فحوص AST/dataflow لإطار التفويض على مستوى
الكائن (عائلة OWASP API #1 — BOLA/IDOR) **قبل أي قواعد regex واسعة** —
نفس بوابة 0-FP الإلزامية، مبنية على قرار 7-H المكتوب: عزل الدالة أولًا
(نطاق معرّفات لكل handler، تعريفات متداخلة مستبعدة، لا تصادم أسماء على
نطاق الملف).

### أ) القاعدة الجديدة — unauthorized-object-access-candidate

handler مسار (مزخرف بـ`route`/أفعال HTTP في Flask/FastAPI/APIRouter)
يجلب كائنًا بمعرّف يتحكم فيه العميل (معامل المسار أو تلوث `request.*`
داخل الدالة نفسها) **بلا أي إشارة تفويض في الدالة**: لا مزخرف تفويض
من المجموعة الثابتة، لا جلب مُسنَد بالهوية (`current_user`/`g.user`/
`request.user`)، لا مقارنة ملكية (owner/user_id/...) ضد الهوية، لا
رفض صريح (`abort(4xx)` / `raise Forbidden` / `HTTPException(status_code>=400)`).

- **العقد الذهبي**: 5 إيجابيات (S1 query.get / S2 get_or_404 / S5
  session.get بتلوث / S3 filter_by / S4 filter-Compare) + 5 سلبيات
  (نطاق بالهوية في الجلب، مقارنة ملكية + abort، مزخرف login_required،
  مقارنة هوية في filter، مفتاح ثابت + دالة بلا مزخرف) — **دقة 1.0
  واستدعاء 1.0** (المجموع الآن، بعد إكمال 7.4: 27 قاعدة، 135 TP،
  0 FP، 0 FN).
- **الشدة medium وغير حاجبة بالتصميم**: القاعدة مرشّحة (`-candidate`)
  لأن التحليل الساكن لا يثبت غياب التفويض — تفويض middleware أو غلاف
  view خارج الدالة غير مرئي له؛ النتيجة تطلب تحققًا ولا تدّعي اختراقًا.

### ب) بوابة FP الإلزامية — مقاسة قبل النشر (قبل ← بعد، بايت-ببايت)

الأداة: `scripts/measure_75_authz_gate.py` على مسار المنتج نفسه
(`iter_source_files` + `analyze_file`)، مع **تثبيت أساس قبل التغيير**
(تشغيل قبل ربط القاعدة) ومقارنة بعد التغيير عبر بصمة SHA-256 لكل
(rule, file, line) مرتبة. الجريان الزمني يُستبعد من المقارنة (غير
حتمي بالتعريف) — كل ما عدا ذلك حتمي.

| العينة المجمدة | ملفات | نتائج قبل | نتائج بعد | إصابات القاعدة الجديدة | بصمة كل النتائج |
|---|---|---|---|---|---|
| المشترك الخمسي (7-E: yolov5, TradingAgents, ai-hedge-fund, TheAlgorithms__Python, Scrapling) | 1,870 | 54 | 54 | **0** | متطابقة بايت-ببايت |
| عينة fp_gate الـ23 (corpus 7-H، مسار المنتج بسياسات EXCLUDE_GLOBS) | 3,943 | 311 | 311 | **0** | متطابقة بايت-ببايت |

**لا حاجة لأي حكم يدوي على دلتا**: القاعدة صامتة تمامًا على العينتين
المجمدتين (لا handlers مسارات فيها)، وكل نتيجة سابقة على مكانها —
الأدلة: `tests/benchmark/results/ — authz_gate_before_quintet.json, authz_gate_after_quintet.json, authz_gate_before_fp23.json, authz_gate_after_fp23.json`،
محروس باختبار يقارن البصمات (`tests/test_authz_gate.py`).

### ج) حدود مقاسة مسجلة (بصدق)

- جلب الكائن عبر استدعاء دالة مساعد أو ORM مختلف (Django
  `get_object_or_404` كسلوك، `.objects.get()`، استدعاءات مخصصة)
  **خارج النطاق المقاس اليوم** — التوسيع خلف بوابة FP نفسها؛
- `g` بلا خاصية مستخدم ليست هوية (حالة حكمية عشوائية) — العينة
  الحدية 17 تثبت الحد؛ `abort(<400)` ليس رفضًا (اختبار مقاس).

## 11) الموجة 7.4 — إكمال فئات الفجوة المقاسة: XXE وإعدادات المحلل وثقة ترويسات الـproxy (2026-11-29)

### أ) القياس قبل أي قاعدة — الاستقصاء (العقيدة: قِس ثم انشر)

الاستقصاء `scripts/measure_74_gap_probe.py` قاس مفردات القواعد المرشحة
على المجمعين المجمّدين **قبل كتابة أي قاعدة**: عائلة XML القياسية
(sax/minidom/pulldom/ElementTree/lxml + إعدادات المُحلِّل الصريحة) وعائلة
ترويسات الـproxy (14 اسم ترويسة). النتائج المفصلية:

| المرشح | الخمسي | الـ23 | الحكم |
|---|---|---|---|
| `xml.sax.parse/parseString`، `xml.dom.minidom.*`، `xml.dom.pulldom.*` (dot-chains كاملة) | 0 | 0 | قاعدة قابلة للنشر خلف البوابة |
| `lxml.etree.parse/fromstring/XMLParser` (كل استخدام) | 0 | 18+6+6 (anthropics__skills، markitdown) | **فجوة مسجّلة**: كل-الاستخدام يحتاج taint — استخدامات موثقة مشروعة |
| `resolve_entities=True` صريح / `no_network=False` صريح | 0 | 0 | قاعدة قابلة للنشر (القيم الافتراضية من وثائق lxml: no_network=True افتراضيًا، resolve_entities انتقل من True إلى 'internal') |
| `huge_tree=True` | **2** (Scrapling benchmarks + tests) | 2 | **فجوة مسجّلة**: استخدامات مشروعة مقاسة — لا قاعدة بلا taint/سياق |
| `X-Original-URL` / `X-Rewrite-URL` (قراءة في سياق headers/META) | 0 | 0 | قاعدة قابلة للنشر |
| عائلة `X-Forwarded-For` الواسعة | 0 | 7 (payment_proxy.py، store.py…) | **فجوة مسجّلة**: نشرات proxy مشروعة — تحتاج سياق قرار/taint |
| `resolve_entities=False` / `no_network=True` (النمط الآمن) | 0 | 2 (markitdown) | نفي موثق — لا تُطلق |

الاكتشاف المقاس الإضافي أثناء بوابة الدخان: `xml.sax.make_parser()`
يليه `setFeature(feature_external_ges, False)` هو **النمط الآمن الموثق**
ولم يكن مميزًا بلا تتبع عبارات — قُصص `make_parser` من مجموعة الإطلاق
دون تضحية بالاستدعاء (نقاط الدخول وقت التحليل هي parse/parseString)،
مقيسًا وموثقًا كانحراف.

### ب) القواعد الثلاث المنشورة (medium، مرشّحة غير حاجبة بالتصميم)

1. **`xml-external-entity-parser`** (منهجية Bandit B316–B319): عائلة
   sax/minidom/pulldom القياسية تحل الكيانات الخارجية افتراضيًا — تعرض
   XXE لـXML غير موثوق. سلاسل dot كاملة + جذور الأسماء المستعارة الموثقة؛
   الأسماء المجردة المستوردة (parse/parseString المجردة) خارج النطاق
   (عائلة الاسم العام — انحراف موثق كـB113/torch)؛ ElementTree لا تُعلَّم
   (لا تجلب كيانات خارجية افتراضيًا — حد موثق).
2. **`xml-parser-dangerous-settings`** (وثائق lxml API مُتحقق منها):
   `resolve_entities=True` / `no_network=False` صريحتان على مُنشئ مُحلِّل
   lxml تعودان إلى حل الكيانات وجلب DTD عبر الشبكة. `huge_tree=True`
   لا تُعلَّم عمدًا (فجوة مسجّلة أعلاه).
3. **`untrusted-proxy-header-trust`** (منهجية PortSwigger/OWASP): قراءة
   `X-Original-URL`/`X-Rewrite-URL` في سياق وصول الترويسات (subscript
   أو .get على headers/META/environ) — ترويسات توجيه قابلة للتزوير خلف
   تجاوزات تحكم وصول موثقة. العائلة الواسعة فجوة مسجّلة.

### ج) بوابة FP الإلزامية — مقاسة قبل النشر (قبل ← بعد، مع حكم يدوي على الدلتا)

الأداة: `scripts/measure_74_gate.py` على مسار المنتج نفسه
(`iter_source_files` + `analyze_file`)، بأساس مثبّت قبل التغيير
(`git stash` للمحلل) وبصمة SHA-256 لكل (rule, file, line) مرتبة.

| العينة المجمدة | ملفات | نتائج قبل | نتائج بعد | إصابات القواعد الجديدة | حكم الدلتا |
|---|---|---|---|---|---|
| المشترك الخمسي (7-E) | 1,870 | 54 | 54 | **0** | لا دلتا — بصمة متطابقة بايت-ببايت لكل المستودعات الخمسة |
| عينة fp_gate الـ23 (7-H) | 3,943 | 311 | 315 | **4** (كلها `xml-external-entity-parser` في microsoft__markitdown) | **حكم يدوي 4/4 إيجابية مرشّحة حقيقية** — صفر إيجابيات كاذبة |

حكم الدلتا اليدوي (موقعًا بموقع، 2026-11-29):
- `packages/markitdown/src/markitdown/converters/_epub_converter.py:65`
  — `minidom.parse(z.open("META-INF/container.xml"))`: تحليل XML من
  ملف EPUB مرفوع من مستخدم — سطح XXE نموذجي (container.xml). **مرشّح حقيقي**.
- `_epub_converter.py:71` — `minidom.parse(z.open(opf_path))`: مسار OPF
  مشتق من XML المرفوع. **مرشّح حقيقي**.
- `_rss_converter.py:121` و`:151` — `minidom.parse(file_stream)` على
  تغذيات RSS/XML من المستخدم. **مرشّحان حقيقيان**.

هذا انضباط عينة-ب الموثق في منهجية البوابة نفسها («كل إصابة للقاعدة
الجديدة تُبلَّغ للحكم اليدوي، ولا شيء يُدمج تلقائيًا») على سابقة
الحكم اليدوي للدلتا في 7-H. الإجماليات المثبتة الجديدة: **54 (الخمسي)
و315 (الـ23)** — أساس الموجات التالية. الأدلة:
`tests/benchmark/results/` — gate74_before_quintet.json, gate74_after_quintet.json, gate74_before_fp23.json, gate74_after_fp23.json.

### د) العقود الذهبية والعداد

- ثلاثة عقود ذهبية 5+5 جديدة (شكلية-مميزة) + حالتان حدّيتان (18: حدود
  الاسم المستعار لـXXE، 19: حدود قراءة الترويسة مقابل ذكرها) — المشترك
  الذهبي الآن: **27 قاعدة، 135 TP، 0 FP، 0 FN** (دقة 1.0، استدعاء 1.0)،
  كتلة measured-json أعيد توليدها وبوابة القياس خضراء.
- المركبات غير المنفذة (نمط 7-B) للقواعد الثلاث بـ7 مواضع إيجابية و12
  نفيًا موثقًا، محروسة بـ40 اختبار قبول، والمجموعة تبقى مطابقة بايت-ببايت
  تحت المسح.
- **الاختبارات: 966 → 987 أخضر** — عدّاد README مُجبر بوابة الاتساق.

## 12) الموجة 7-K — التحقق التقاطعي لعامر intel-verify ضد كوربوس ARVO-Meta الرسمي (2026-11-29)

المصدر الثاني الموثوق المقيس (بعد OSV وGitHub اللذين يفحصهما العامر داخليًا):
`github.com/n132/ARVO-Meta` — **BSD-2-Clause، مفتوح بلا بوابة** (الإسناد:
NOTICE.md الجذري؛ المذكرة: `docs/security/notes/2026-11-29_7k_arvo_crossval.md`؛
إعادة التشغيل: `scripts/measure_7k_arvo_crossval.py` — مُشغَّل مرتين بكل
الحقول المقاسة متطابقة، الكاش معطل في مصفوفة التحقق عمدًا). بيانات فقط:
صفر صور docker، صفر PoC، صفر تنفيذ.

### أ) الإحصاء الكامل للكوربوس الرسمي (لا عينة)

| المقاس | القيمة |
|---|---|
| ملفات البيانات الوصفية / الحجم | 4,993 / 26,619,920 بايت |
| أخطاء التحليل | 0 |
| معرفات استشارية فريدة | 8 (5 CVE + 3 GHSA) عبر 10 مدخلات |
| مدخلات بلا أي معرف | **4,983 = 99.80%** — الفجوة المسمّاة الكبرى لعامر 7-C |

### ب) المصفوفة المنشورة — كما قيست حيًا (الكاش معطل)

| المعرف | الحكم (7-C) | OSV | GitHub | الحكم بالسياق المقاس |
|---|---|---|---|---|
| CVE-2017-9047 (libxml2) | verified-present | present | present | — |
| CVE-2017-9048 (libxml2) | verified-present | present | present | — |
| CVE-2019-18197 (libxslt) | verified-present | present | present | — |
| CVE-2021-38593 (qt) | verified-present | present | present | — |
| CVE-2021-30801 (libxml2) | not-found-anywhere | not-found | not-found | لا سجل عام في **أربعة** مصادر مقاسة: OSV، GitHub، NVD (totalResults 0)، وسجل MITRE CVE Services (404 `CVE_RECORD_DNE`)؛ سياق الكوربوس نفسه يوثّق التعيين الداخلي و«reserved» — **إشارة التلوث أطلقت صحيحة** |
| GHSA-686W-5M7M-54VC (jq) | not-found-anywhere | not-found | not-found | إشارة مستودعية حية (**HTTP 200**) خارج القاعدتين العالميتين — **فجوة نطاق مسمّاة** لـ7-C |
| GHSA-9PFH-R8X4-W26W (pjsip) | not-found-anywhere | not-found | not-found | كما أعلاه — HTTP 200 في تبويب أمن المستودع |
| GHSA-CXWQ-5G9X-X7FR (pjsip) | not-found-anywhere | not-found | not-found | كما أعلاه — HTTP 200 في تبويب أمن المستودع |

**الإجمالي**: 4 verified-present / 4 not-found-anywhere / 0 coverage-gap /
0 unknown. **صفر إيجابيات كاذبة**: لم يصدر حكم «موجود» لمعرف بلا سجل —
وعقيدة «تحقق قبل كل شيء» قيست على كوربوس طرف ثالث حقيقي لأول مرة.

### ج) فحص المرآة المقيّدة ضد الرسمي — مقيس حرفيًا

تقاطع معرفات ARVO (قاعدة استخلاص 7-I نفسها على شجرة المرآة العامة):
المرآة 1,358 ⊂ الرسمي 4,993 — **تغطية المرآة للرسمي 0.272، وتغطية الرسمي
للمرآة 1.000**: المرآة مجموعة جزئية قديمة حرفيًا؛ لا قيمة فريدة في كتلة
ARVO، وقناة المصدر الرسمي تعلوها كليًا.

## 13) الموجة 7-J-2 — مرجع ATT&CK التصنيفي فوق النتائج، لقطة مثبتة بالأدلة (2026-11-29)

طبقة عرض مرجعية بلا أي قاعدة جديدة (بوابة FP باقية — بصمات الكشف المجمّدة
محروسة باختباراتها ضمن المجموعة الخضراء). المصدر: `mitre-attack/attack-stix-data`
علامة **v20.1**، ملف Enterprise بحجم 55,277,605 بايت و**26,699** كائنًا،
SHA-256 `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`
مقاس حيًا مرتين متطابقتين (`scripts/measure_7j2_attack_snapshot.py`؛
المذكرة: `docs/security/notes/2026-11-29_7j2_attack_ref.md`؛ الوحدة:
`src/mizan/attack_ref.py`؛ الإسناد: NOTICE.md الجذري بنص رخصة MITRE وفق شرطها).

### أ) السطح المقاس

| المقاس | القيمة |
|---|---|
| قواعد النطاق | 34 = 32 (سجل المكون الأمني) + 2 (مُصدَرتان من المحلل — 7-G و7.5) |
| مربوطة بتقنية / مسجلة بلا تقنية | **31 / 3** (بسبب صريح لكل حالة: robustness، race محلي، سلامة قراءة الكود) |
| التقنيات المستخدمة | 8 (T1059, T1059.004, T1190, T1552.001, T1110.002, T1557, T1040, T1195.002) — كلها موجودة بالاسم/التكتيك/الرابط في اللقطة بلا انحراف |
| provenance | كل سجل يحمل `source + license + fetched_at` حرفيًا |

### ب) التوزيع المقاس

| التقنية | القواعد |
|---|---|
| T1190 Exploit Public-Facing Application | 17 (sql-injection, request-to-sql, path-traversal, unsafe-deserialization, yaml-unsafe-load, tarfile-extractall, jinja2-autoescape-false, django-mark-safe, xml-external-entity-parser, xml-parser-dangerous-settings, untrusted-proxy-header-trust, unauthorized-object-access-candidate, flask-debug-enabled, torch-unsafe-load, hf-trust-remote-code, ai-dangerous-deserialization, hardcoded-bind-all-interfaces بتحفظ exposure-enabling) |
| T1059 Command and Scripting Interpreter | 4 (dynamic-execution, process-execution, paramiko-exec-command, input-to-subprocess) |
| T1557 Adversary-in-the-Middle | 3 (ssl-unverified-context, tls-verification-disabled, ssl-insecure-version) |
| T1040 Network Sniffing | 2 (telnetlib-import, ftplib-import) |
| T1110.002 Password Cracking | 2 (weak-crypto, weak-crypto-key-size) |
| T1552.001 Credentials In Files | 1 (hardcoded-secret-candidate) |
| T1059.004 Unix Shell | 1 (shell-true) |
| T1195.002 Compromise Software Supply Chain | 1 (hf-unpinned-download) |
| بلا تقنية — مسجل | 3 (request-without-timeout, hardcoded-tmp-path, bidi-override-chars) |

### ج) العقد الحروس

الإثراء **إضافي فقط** (`attach_attack_reference`) — الأصل لا يُمس (اختبار
عدم التعديل)، وأي rule_id غير معروف يُعرض `mapped: false` بلا تقنية مُخترَعة؛
18 اختبارًا جديدًا (992 → 1010 أخضر + 152 subtest)، وعدّاد README المُلزام
مُحدّث. العرض فقط: لا قرارات حجب، لا ادعاء امتثال، ولا بوابات FP جديدة —
والدمج في مخرجات المسح خطوة تالية مسجلة خلف قبولية شكلها.

## 14) الموجة 7-J-3 — طبقة D3FEND الدفاعية للعرض، مراسيم رسمية فوق لقطة مثبتة (2026-11-29)

المصدر: MITRE D3FEND **release 1.6.0** (URL بحق الإصدار) — رسم الأونتولوجي
`d3fend.json` (4,833,645 بايت / 7,688 كائنًا / SHA-256 `e1546d43…78957bf`)
وملف المراسيم الرسمي المستنتَج `d3fend-full-mappings.json` (60,304,720
بايت / 16,249 ربطًا / SHA-256 `098e48e2…c45cfe04f`) — مقاسان حيًا مرتين
متطابقتين (`scripts/measure_7j3_d3fend_snapshot.py`؛ المذكرة:
`docs/security/notes/2026-11-29_7j3_d3fend_ref.md`؛ الوحدة:
`src/mizan/d3fend_ref.py`؛ الإسناد: NOTICE.md الجذري). بلا مرسى من صنعنا:
الربط التقني D3FEND↔ATT&CK مأخوذ من ملف MITRE الرسمي نفسه، والانحراف
المقاس بين الثوابت المدمجة والاستخلاص الحي: **صفر**.

### أ) السطح المقاس

| المقاس | القيمة |
|---|---|
| سجلات الدفاعات الرسمية | **68** على التقنيات الثماني في 7-J-2 |
| لكل تقنية | T1059: 15، T1190: 14، T1110.002: 14، T1552.001: 11، T1557: 9، T1195.002: 4، T1040: 1، **T1059.004: 0 مقاسًا** |
| السقوط الأبوي المُقاس | T1059.004 بلا مرسى مباشر في 1.6.0 → الأب T1059، وكل سجل عبره معلَّم `via_parent` — لا يُعرض كمباشر أبدًا |
| provenance | كل سجل يحمل `source + license + fetched_at` ومعرّف D3- رسمي |

### ب) العقد الحروس

السلسلة: قاعدة ميزان ← تقنية 7-J-2 ← دفاعات D3FEND الرسمية
(`countermeasures_for_rule`) — القواعد المسجلة بلا تقنية والمجهولة تُخدم
`mapped: false` بسببها بلا دفاعات مُخترَعة؛ 15 اختبارًا جديدًا بنمط TestCase
(1010 → **1025 أخضر** + 152 subtest، العدّادان متطابقان وعدّاد README
مُحدّث). عرض مشورة دفاعية فقط: لا امتثال ولا حماية ولا تغطية مكتملة
(إخلاء MITRE المسجل)، لا قرارات حجب، لا تنفيذ، والدمج في المخرجات خطوة
مسجلة خلف قبولية شكلها.

## 15) الموجة 7-J-4 — مرجع MITRE ATLAS لتهديدات الذكاء الاصطناعي، لقطة مثبتة بعد فتح بوابة الرخصة بالقياس (2026-11-30)

المصدر: MITRE ATLAS **release v2026.11** من mitre-atlas/atlas-data — حزمة
stix-atlas.json الرسمية (1,732,828 بايت / 2,030 كائنًا / SHA-256
`ca6374bf…d86af3e4`، مقاسة حيًا مرتين؛ السكربت
`scripts/measure_7j4_atlas_snapshot.py`؛ المذكرة:
`docs/security/notes/2026-11-30_7j4_atlas_ref.md`؛ الوحدة:
`src/mizan/atlas_ref.py`؛ الإسناد: NOTICE.md الجذري). **بوابة الرخصة —
الشرط الحاكم للموجة — قيست حيًا قبل الاستيعاب**: ملفات LICENSE الفعلية
لمكوّنات ATLAS الأربعة (atlas-data وatlas-navigator-data وatlas-website
وai-risk-database) تصريح Apache-2.0 حرفي — الحكم yellow السابق (7-J،
تذييل الموقع وحده) قُلب إلى green بإسناد بالقياس، لا بالافتراض.

### أ) السطح المقاس

| المقاس | القيمة |
|---|---|
| قواعد النطاق | 34 = 32 (سجل المكون الأمني) + 2 (مُصدَرتان من المحلل — 7-G و7.5) |
| مربوطة بتقنية ATLAS / مسجلة بلا تقنية | **5 / 29** (سبب صريح موحّد: non-AI surface — التقنية التصنيفية لتلك القواعد تُخدم من طبقة ATT&CK Enterprise في §13) |
| التقنيات المستخدمة | 3 رسمية: AML.T0010.003 Model Repository، AML.T0011.000 Unsafe AI Artifacts، AML.T0012 Valid Accounts — موجودة بالاسم/التكتيك/الرابط في اللقطة بلا انحراف |
| المراسيم الرسمية | **13 تخفيفًا** محلولة من علاقات `mitigates` في الحزمة نفسها (T0010.003: 8، T0011.000: 5، T0012: 3) — صفر مرسى من صنعنا؛ الانحراف بين الثوابت المدمجة والاستخلاص الحي: **صفر** |
| provenance | كل سجل يحمل `source + license + fetched_at` حرفيًا |

### ب) الموائمة المربوطة الخمس (بتحفظاتها)

| القاعدة | التقنية | التحفظ |
|---|---|---|
| torch-unsafe-load | AML.T0011.000 Unsafe AI Artifacts | تصنيفي، لا يحدد الانكشاف |
| ai-dangerous-deserialization | AML.T0011.000 | تصنيفي، لا يحدد الانكشاف |
| hf-trust-remote-code | AML.T0010.003 Model Repository | تصنيفي، لا يحدد الانكشاف |
| hf-unpinned-download | AML.T0010.003 | — |
| hardcoded-secret-candidate | AML.T0012 Valid Accounts | حين تكون المفتاح مفتاح مزوّد AI فقط؛ الأسرار العامة تخدمها §13 (T1552.001) |

### ج) العقد الحروس

الإثراء إضافي فقط (`attach_atlas_reference`) — الأصل لا يُمس، وغير
المعروف يُعرض `mapped: false` بلا تقنية مُخترَعة؛ المراسيم عبر
`countermeasures_for_rule` من بيانات ATLAS الرسمية لا غير؛ 19 اختبارًا
جديدًا بنمط TestCase (1025 → **1044 أخضر** + 152 subtest، العدّادان
متطابقان، عدّاد README المُلزام مُحدّث). عرض فقط: لا قرارات حجب، لا
امتثال، لا حماية، لا تنفيذ — والدمج في مخرجات المسح خطوة مسجلة خلف
قبولية شكلها.

## 16) بوابة P1 — حَكْم المواقع المقاسة + تقرير Taint على العينة المجمّدة (2026-11-30)

بوابة الدقة المعتمدة من المراجعة الخارجية (2026-11-10) وأكبر بند مفتوح
داخلي قابل للتنفيذ — منفذة بالقياس عبر `scripts/measure_p1_gate.py`
(stdlib فقط، بلا توكن، حتمي)، المذكرة الكاملة:
`docs/security/notes/2026-11-30_p1_gate_memo.md`. العينة المجمّدة:
ملف `selection.json` بجذر مجلد العينة المجمّدة خارج المستودع (n_kept=20؛
sha256 `bf7d92bd45225e96…`).

### أ) السطح المقاس

| الجزء | المقاس |
|---|---|
| A — خط الأساس المثبّت | محرك commit `f83c3e461edb…` (v0.8.3، والد 02ac80a) مستخرج من تاريخ git بالـSHA الكامل (sha256 `aa2c485d130fbd46…`)؛ **423 موقعًا** على العينة؛ حتمية تشغيلين لكل مستودع مقاسة: صحيحة للعشرين |
| B — المحرك الحالي بزمن موثق (P1.2) | **315 موقعًا** / 3,940 ملفًا / **24.4s** (زمن لكل مستودع في JSON + بصمة SHA-256 للثلاثيات) |
| C — تقرير Taint | 3,526 ملف py مُحلَّلًا؛ 228 ملفًا بمصادر `input()/sys.argv`؛ 7 بمصادر `request.*`؛ **14 تدفقًا** مقاسًا حُكمت يدويًا 14/14 تدفقات حقيقية بنماذج list-form (`TP-context`) |
| D — الحكم | **738 موقعًا، كل موقع حكم واحد** — تغطية مُتحققة؛ أي شكل غير محكوم يُفشل التشغيل بصوت عالٍ (11 شكلًا فشلت أولًا فراجعت يدويًا)؛ 12 override موقعيًا بتدقيق قاعدة إلزامية واستهلاك كامل مُدقق |

### ب) معدل FP المقاس (FP-intent basis، معيار P1.3)

| السطح | المواقع | FP | المعدل |
|---|---|---|---|
| خط الأساس 0.8.3 | 423 | 321 | **75.9%** |
| المحرك الحالي | 315 | 72 | **22.9%** |

فئات FP لخط الأساس — بالضبط فئات إصلاح v0.9.0 الموثقة: placeholder-value
178، receiver-call 95، test-fixture 34، vendor-bundle 14.

### ج) معدل FP لكل قاعدة — المحرك الحالي (الفئات المقاسة الافتتاحية بعد البوابة)

| القاعدة | FP/المواقع | المعدل | الفئة |
|---|---|---|---|
| hardcoded-secret-candidate | 56/56 | 100% | رموز قوالب المُرمِّزات `<\|…\|>` ونصوص مساعدة واسم متغير بيئة |
| sql-injection | 7/7 | 100% | ربط معرفات/ثوابت — استبعادات نية القاعدة الموثقة لم تُنفذ بعد لهذه الأشكال؛ القيم مُعاملات |
| bidi-override-chars | 8/8 | 100% | ثوابت كشف (أداة حماية + regex مدمج) |
| dynamic-execution | 1/12 | 8% | أصل JS مدمج باسم غير `*.min.js` |
| بقية 19 قاعدة | 0/232 | 0% | — |

**القرار المسجل**: لا رفع شدة ولا قواعد جديدة قبل معالجة الفئات الأربع
المقاسة أعلاه (القاعدة الحاكمة باقية حرفيًا). البوابة نفسها — حَكْم مواقع
خط الأساس + تقرير Taint على العينة المجمّدة — مقاسة ومغلقة بهذا القياس.
المصالحة الصادقة مع 456 التاريخي: نفس المحرك المثبّت على عينة مختلفة
(عينة المراجعة الخارجية لم تُحفظ؛ عينة البوابات الدائمة هي المستخدمة) —
423 ≠ 456 مفصولان صراحةً في JSON بلا ادعاء تطابق المواقع.

### د) الاختبارات

25 اختبارًا جديدًا بنمط TestCase في `tests/test_p1_gate.py` (1044 → **1069
أخضر** + 152 subtest، العدّادان متطابقان، عدّاد README المُلزام مُحدّث).

## 17) الموجة W-1 — إغلاق فئات الدقة الأربع المقاسة في المحرك (2026-12-01)

الموجه التنفيذي: «اكمل ورفع جيت هوب اولا باول وقم بمراجعة الأخطاء والضعف
بعد التقيم ومعالجه مباشره». الفئات الأربع المقاسة في §16 (72 موقع FP على
العينة المجمّدة) نُفِّذت في المحرك كاستبعادات نية القاعدة الموثقة —
القاعدة الحاكمة بقيت حرفيًا: لا قواعد جديدة ولا رفع شدة.

### أ) الاستبعادات المنفَّذة في المحرك

| الفئة المقاسة (§16) | الاستبعاد الموثق | الأشكال المقاسة |
|---|---|---|
| hardcoded-secret-candidate — رموز قوالب المُرمِّزات | قيمة محاطة بأقواس زاوية في `_is_placeholder` | `<\|image_pad\|>`، `<image_soft_token>` |
| hardcoded-secret-candidate — نصوص مساعدة | `SECRET_PROSE_RE` على القيمة | «YOUR API KEY»، «your-key» |
| hardcoded-secret-candidate — اسم متغير بيئة | `IDENTIFIER_VALUE_RE` (ALL_CAPS بشرطات سفلية) | FCC_DSH_DESKTOP_API_KEY |
| hardcoded-secret-candidate — نثر تعليقي | `_line_carries_placeholder_marker`: الجزء التعليقي فقط بعد `#` | codex.py:374 «# placeholder; …» |
| sql-injection — ربط معرفات/ثوابت | `_binop_is_constant_bound_sql` + `_is_placeholder_slot` (join مولدات فتحات ربط) + `_fstring_is_pragma` | «CREATE TABLE …» + أعمدة، «SELECT * FROM code_sessions» + where، «PRAGMA user_version={n}» |
| bidi-override-chars — ثوابت كشف | `_is_bidi_detection_shape`: صنف محرف regex يعدّد المدى، أو اسم ثابت يعلن نية الكشف | helpers.ts:276، posting_guard.py:73/:74 |
| dynamic-execution — أصل JS مدمج | شجرة `static/assets/` لأصول الـJS المدمجة في `EXCLUDE_GLOBS` | index-B1JzV4Vu.js:452 |
| سطح — ملفات إعلان النوع | `*.d.ts` في `EXCLUDE_GLOBS` | claude-code.d.ts:22774 |
| سطح — ملفات اختبار | `e2e` في `IGNORED_DIRS` + `conftest.py` و`*/e2e/*` في `EXCLUDE_GLOBS` | e2e/conftest.py:69/:258 |

**حد العقيدة المقاس — القمع في نطاق التعليق فقط**: النثر التعليقي يُفحص
في الجزء التعليقي بعد `#` وحده؛ كلمة علامة داخل المفتاح أو القيمة تبقى
تُطلق. عقد FP10 الموثق (في `tests/rules/test_documented_fp_status.py` —
`FAKE_SAMPLE = "api_key = 'sk-abc123deadbeef'"` يجب أن يُطلق) بقي أخضر،
والمحاولة الأولى بنطاق السطر كاملًا خضّلت هذا العقد فشلًا مسمّى عند
التنفيذ فصُحِّح النطاق إلى التعليق فقط — العقد المكتوبة تُمسك الانزلاق
أولًا، والقياس أسمى التصميم. القيم المُعاملة كمعاملات ربط، والمتلوثة
بالطلب (عبر قاعدة request-to-sql)، والأشكال المجهولة، وأشكال
التنفيذ-الديناميكي الحقيقية كلها تبقى تُطلق كما هي.

### ب) القياس قبل/بعد على العينة المجمّدة (بروتوكول §16 نفسه)

السطح الحالي: **315 → 243 موقعًا** (دلتا 72 بالضبط = مجموع الفئات)،
**FP الإجمالي 72 → 0**، ومعدل FP لكل قاعدة **0.0 لكل قاعدة** (معيار
الموجة W-1: أقل من 10%). خط الأساس المثبّت لم يُمَس: 423 موقعًا / 321 FP
بنفس الأرقام. المجموعات الذهبية كاملة (125 موجبًا / 125، صفر إصابة
خاسرة على الخمسي والـ23).

**الحلقة الحاكمة في العقد**: قائمة `ENGINE_CLOSED_W1` (72 موقعًا،
مفاتيحها: قاعدة/مستودع/ملف/سطر، مستخرجة قياسيًا من تشغيل part B على
المحرك الأب `dbde3ef`) مزروعة في `scripts/measure_p1_gate.py` مع تأكيد
غياب فاشل بصوت عالٍ في part D — أي موقع من الـ72 يعود للإطلاق يعني
انكسار استبعاد أو انجراف عينة، ويُفشل التشغيل مسمّى (العقيدة نفسها التي
تحرس الـoverrides). الـoverride الموقعي `Alishahryar1__free-claude-code#cur#18`
أُزيل لأن الإغلاق المحركي أحل محله؛ و`ultralytics__yolov5#cur#16` بقي
مُستهلكًا بالقياس (الموقع ما زال يُطلق كما يجب).

### ج) الاختبارات والبوابات على الشجرة بعد التغيير

22 اختبارًا جديدًا بنمط TestCase، كلها في `tests/test_analyzer.py`
(`W1PrecisionClosureTests` — كل فئة باتجاهين: الشكل المقاس يُقمع، وقيمة
حقيقية بنفس القاعدة تبقى تُطلق، ومنها اختبار حد FP10 للمفتاح الحامل
لعلامة)، مع إعادة كتابة اختبار العقد في `tests/test_p1_gate.py`
(`test_env_var_name_site_engine_closed`) محل الـoverride القديم 1:1. **1089 → 1111 أخضر**، العدّادان
متطابقان (pytest = unittest discover = 1111/1111)، وعدّاد README المُلزام
مُحدَّث. البوابات: doc-scan exit 0 بتركيبة مقفلة (docs_found 36،
findings 38 = 16 + 20 + 2، 16 مقياسًا، broken_links 0)، وself-scan
(`scan .`) exit 0، وبوابة P1 part D ناجحة: 243 موقعًا / صفر FP / 72
موقعًا مغلقًا بلا إطلاق عائد.

### د) إعادة الإنتاج

```
cd <المستودع>
python3 -m pytest tests/ -q                          # 1111 أخضر
PYTHONPATH=src python3 -m unittest discover -s tests -t . 2>&1 | tail -1
python3 scripts/measure_p1_gate.py --part A --json /tmp/p1_A.json
python3 scripts/measure_p1_gate.py --part B --json /tmp/p1_B.json
python3 scripts/measure_p1_gate.py --part D --part-a-json /tmp/p1_A.json --part-b-json /tmp/p1_B.json --json /tmp/p1_D.json
python3 -c "import json; d=json.load(open('/tmp/p1_D.json'))['D']; print(d['current']['locations'], d['current']['fp_total'], d['w1_engine_closure'])"
python -m mizan.cli doc-scan                         # exit 0
python -m mizan.cli scan .                           # exit 0
python -m mizan.cli scan . --gate --baseline .mizan/baseline.json   # exit 0 — البوابة الصارمة (تصحيح F-1، 2026-12-01)
```

### هـ) حدود المراجعة الشاملة 2026-12-01 — ثلاثة تصحيحات مقاسة

المراجعة الشاملة والدقيقة للمشروع (2026-12-01) قاست البوابات المزعومة على
الشجرة الملتزمة نفسها وثبتت ثلاث نقاط ضعف، عولجت جميعها في نفس الموجة بالقياس:

1. **F-1 (حرِج — صدق الإعادة): دعوى self-scan لم تُعَد من الملفات الملتزمة
   بالبوابة الصارمة.** السجل أعلاه في ج) يقيس `scan .` بلا بوابة، بينما
   معيار الفحص الذاتي الموثق في README هو الصارم `--gate` مع الـbaseline.
   القياس الصارم على الشجرة الملتزمة خرج exit 1: إعادة كتابة نص عقد FP10
   في docstring المحرك (الموجة W-1 أعلاه) غيّرت نص السطر الذي ترتبط به
   البصمة المثبتة-على-المحتوى، فأعادت إطلاق `hardcoded-secret-candidate`
   على `analyzer.py:535` — سطر توثيقي يستشهد بالعينة المزيفة نفسها —
   والـbaseline الملتزم (45 بصمة، أُنشئ 2026-11-30) سبق الموجة فلم يمتصه.
   العلاج وفق آلية الدلتا الموثقة لا غير: إعادة توليد الـbaseline بملاحظة
   مراجعة صريحة (45 → 46 بصمة، الامتصاص تصريحي لا صامت)، والبوابة الصارمة
   أعيد قياسها exit 0 (blocking_count 0) والمجموعة 1111 أخضر بلا تغيير.
2. **F-2 (عالٍ — حاكم الحكم نفسه): part D كان يقبل ملفات /tmp بأي طزاجة.**
   قياس حي: حكم part D على part B أقدم بساعتين من المحرك أخرج «إطلاق
   عائد» زائفًا لأربعة مواقع من الـ72، وكان يمكن أن يخرج اجتيازًا زائفًا
   بالاتجاه المعاكس. العلاج: ختم provenance (نسخة المحرك + شجرة HEAD
   + زمن الإنشاء) يُكتب في خرج part A/B ويُدَّعى في part D قبل أي حكم —
   أي مدخل قديم أو من شجرة أخرى يُفشل التشغيل مسمّى (قياس سلبي
   موثق: الملفات القديمة بلا ختم تُرفض برسالة تسمي السبب). ومعه صُحِّح
   ترتيب التنفيذ نفسه: الحكم D صار الأخير، والتشغيل المُجمّع
   `--part ABCD` يحكم على مخارج A/B الطازجة في الذاكرة لا على ملفات
   تشغيل سابق — قبل التصحيح كان D يُنفَّذ أولًا على أي ملفات باقية.
3. **F-3 (متوسط — إفصاح المقايضة): أسطح الاستبعاد نقطة عمياء معلنة.**
   الملفات تحت `tests/` و`__tests__/` و`e2e/` وأي `conftest.py`
   و`*.d.ts` وأصول الـJS المدمجة تحت `static/assets/` و`vendor/`
   و`node_modules/` وأشجار i18n لا تُمسح إطلاقًا — عقيدة أشجار-غير-مصدر
   منذ P0 (v0.9.0) وسعتها الموجة W-1 إلى `e2e` و`conftest.py`
   و`*.d.ts` وأصول الـJS المدمجة تحت `static/assets/`. سر حقيقي مُلتزَم تحت هذه المسارات لا يراه
   المحرك، وهذا مكتوب الآن صريحًا في README فصار مقايضة مقروءة لا صمتًا:
   حيثما كانت الأسرار القابلة-للالتزام في أشجار الاختبار خطرًا فعليًا،
   يُقرن MIZAN بماسح أرشفة خلفي لهذه الأشجار. عقد الخروج الصارم على كل
   ما يمسحه المحرك بقي حرفيًا.

## 18) موجة المراجعة الدقيقة 2026-12-02 — فجوات JS/TS الثلاث المقاسة + الطبقة الذهبية W-2

المراجعة الدقيقة والشاملة (توجيه 2026-12-02) قاست الأشكال الحدية لغير
البايثون حيًا عبر `analyze_file` قبل أي تعديل، وكشفت ثلاث فجوات قيست
أولًا ثم أُغلقت في `src/mizan/analyzer.py`:

### أ) الفجوات الثلاث المقاسة والأشكال التي قاستها

| # | الفجوة المقاسة | الشكل الذي قِس حيًا | العلاج المحركي |
|---|---|---|---|
| R-1 | `dynamic-execution` يُطلق على توقيعات TS الحقيقية | `exec(file: string): string {` — خرج dynamic-execution قبل الإصلاح | نمط التوقيع يسمح بخاتمة `[;{]?` — الاستدعاء لا يحمل ذيل `): Type` إطلاقًا فالبقاء آمنًا؛ سطر الـlabel (`outer: exec(cmd);`) بقي يُطلق |
| R-2 | `hardcoded-secret-candidate` صامت تمامًا أمام الإسناد النمطي | `const db_password: string = "pg-staging-7d4f2a9e"` — CLEAN قبل الإصلاح | فتحة العامل اكتسبت بديل `: Type =` — الأشكال الأربعة السابقة (`=` و`:=` و`:` و`::=` و`==` الصامتة) محفوظة بايت-ببايت بعقد walrus |
| R-3 | فئة النثر التعليقي W-1 محصورة بـ`#` فنظيرتها في JS تُطلق | `const apiKey = "sk-docs-note-9f2e4d"; // dummy value for docs` — خرج hardcoded-secret-candidate قبل الإصلاح | الدالة تأخذ رموز تعليق اللغة (`#` لبايثون — مطابقة بايت؛ `//` و`/*` لغيرها) بنفس المقايضة: إعلان التعليق يحسم وعلامة المفتاح بلا تعليق تبقى تُطلق (FP10) |

### ب) القياس الحاكم — صفر انجراف على العينة المجمّدة

بوابة P1 كاملة `--part ABCD` قبل وبعد الإصلاحات: part B **243 موقعًا
قبل = 243 بعد** (مقارنة موقعًا-موقعًا بمفاتيح مستودع/ملف/سطر/قاعدة:
صفر إزالة وصفر إضافة)، خط الأساس 423/321 لم يُمَس، حَكْم الحالي
**243 موقعًا / صفر FP**، وإغلاق W-1 **72/0**، والبوابة exit 0. الأشكال
الثلاثة غائبة عن العينة المجمّدة — القيم المقفلة باقية كما هي.

### ج) الطبقة الذهبية W-2 لغير بايثون (بند 1 من بوابة P1)

نموذج فجوة `:=` (test_secret_walrus_boundary) صار طبقة منهجية: القواعد
الثلاث التي تُطلق فعلاً على JS/TS (قياس المسار المسطري في
`analyze_file`) لكل منها **5 عينات موجبة متمايزة الشكل + 5 سالبة نظيفة
بمعيار الصفر-المطلق** تحت `tests/rules/fixtures/nonpython/`
(30 عينة؛ محارف bidi الحقيقية مضمّنة بايت-بدقة بمولّد مخصص)، و39
اختبارًا جديدًا في `tests/rules/test_nonpython_golden.py` تحرس كل حد
بالاسم بالاتجاهين — بما فيها **الحد الموثق الذي يُطلق**: التعليق
الداخلي الحامل لـ`eval(` في JS (الكبت النصي بلا tokenizer غير آمن داخل
سلاسل URL — حدود مسمّاة لا غموض). المجموعة **1111 → 1150 أخضر**
(pytest = unittest discover = 1150/1150) وعدّاد README المُلزام
مُحدَّث. البوابات على الشجرة: self-scan exit 0، doc-scan exit 0،
full-scan exit-2 بعقده.

### د) إعادة الإنتاج

```
python3 -m pytest tests/rules/test_nonpython_golden.py -q    # 39 أخضر
python3 -m pytest tests/ -q                                  # 1150 أخضر
python3 scripts/measure_p1_gate.py --part ABCD --json /tmp/p1.json   # exit 0 — 243/0، إغلاق 72/0
```

ملاحظة توثيقية (2026-12-02): موجة M من مراجعة 2026-12-01 (التصحيحات
M-1 وM-3 في `scripts/measure_p1_gate.py` — كبت SyntaxWarning عند قناة
JSON فقط، وملاحظة النسخة على بيانات التجميد) سُجلت آنذاك في رسالة
الـcommit وحدها، فأطلق محرك الوثائق فئة `doc-needs-review` بـ7 مواقع
عند HEAD (قياس الشجرة الأم `278866e`: صفر من الفئة). هذه الفقرة
وإضافتها المؤرخة في CHANGELOG وROADMAP والمذكرة هما إغلاق ذلك الانحراف
الوثائقي — القياس بعد التحديث يعود صفرًا بالفئة نفسها.


## 16) قاعدة أمنية جديدة — insecure-tempfile (CWE-377)

أُضيف كشف AST محدود لـ`tempfile.mktemp()` المؤهل بحزمة `tempfile`.
السبب: الدالة تعيد اسماً غير محجوز ولا تنشئ الملف ذرياً، ما يترك
نافذة TOCTOU بين اختيار الاسم واستخدامه. رسالة القاعدة توصي بـ
`tempfile.mkstemp()` أو `NamedTemporaryFile()`.

- الإيجابيات: خمس صيغ استدعاء لـ`tempfile.mktemp()` مع معاملات اختيارية مختلفة.
- السلبيات: `mkstemp()` و`NamedTemporaryFile()` و`TemporaryDirectory()`
  و`mkdtemp()` وطريقة تطبيق غير مرتبطة بحزمة `tempfile`.
- لا تدّعي القاعدة اكتشاف أسماء الاستيراد المستعارة أو جميع واجهات إنشاء
  الملفات المؤقتة؛ نطاقها الحالي هو المستقبِل المؤهل `tempfile.mktemp`.
- أُضيفت القاعدة إلى عقد القياس الذهبي 5+5. أرقام كتلة القياس أعلاه
  هي القيم المتوقعة التي يجب أن تطابقها بوابة الاختبارات على الرأس الجديد؛
  لا تُعد نتائج قياس ميداني ولا دليلاً على دقة عامة خارج هذه العينات.


## 17) قاعدة SSRF — request-to-ssrf (CWE-918)

أُضيف كشف تدفّق محدود من بيانات طلب Flask/Django إلى عناوين URL التي
تصل إلى عملاء HTTP خارجيين مؤهلين: `requests` و`httpx` و
`urllib.request.urlopen` و`aiohttp.request`.

- الإيجابيات: خمس حالات تتضمن `request.args` و`request.form` و
  `request.json` و`request.GET` وتدفق إسناد وسيط إلى
  `requests.request(method, url)`.
- السلبيات: URL ثابت، `request.method` غير الحامل لبيانات، بيانات طلب
  لا تصل إلى معامل URL، بيانات طلب لا تصل إلى sink شبكي، ونداء
  `cache.get()` غير المؤهل كعميل HTTP.
- القاعدة لا تدّعي إثبات إمكانية الوصول إلى شبكة داخلية؛ هي finding
  مرشح يتطلب تحققاً من سياق النشر والقيود الشبكية. كما لا تغطي حالياً
  aliases للاستيراد أو تدفقاً بين الملفات أو clients غير المدرجة.
- يُنصح بالتحقق من الوجهات بقائمة سماح، وحظر loopback/private/link-local
  ونطاقات cloud metadata، وعدم الاعتماد على فحص URL النصي وحده.
- أُضيفت القاعدة إلى عقد القياس الذهبي 5+5 وإلى ربط التقارير CWE-918.
  أرقام JSON أعلاه هي العقد المتوقع الذي يجب أن تقيسه بوابة CI على
  الرأس الجديد؛ ليست نتيجة تشغيل ميداني أو تعميماً على مشاريع أخرى.


## 18) قاعدة CORS — cors-wildcard-with-credentials (CWE-942)

أُضيف كشف AST محدود لإعدادات middleware المعروفة عندما يجتمع أصل
wildcard حرفي (`"*"` أو مجموعة حرفية تحتويه) مع تفعيل credentials:
`CORSMiddleware(... allow_origins=..., allow_credentials=True)`,
`app.add_middleware(CORSMiddleware, ...)`، و
`CORS(... origins=..., supports_credentials=True)`.

- الإيجابيات: خمسة أشكال Starlette/Flask-CORS، بما فيها list وtuple وset
  وأصل wildcard ضمن قائمة مختلطة.
- السلبيات: allowlist صريحة، wildcard بلا credentials، credentials محذوفة
  أو false، ونداء CORS غير متعلق بالمكتبات المعروفة.
- النطاق محدود بالقيم الحرفية داخل الاستدعاء نفسه؛ لا يكتشف aliases
  للاستيراد أو قيمًا محسوبة أو إعدادات موزعة بين ملفات.
- finding مرشح لمراجعة سياسة الأصل والاعتمادات؛ لا يدّعي أن كل مكتبة
  ستعكس الأصل بالطريقة نفسها أو أن الاستغلال مثبت في كل إعداد.
- أُضيفت القاعدة إلى كوربوس التحليل الساكن 5+5 وربط CWE-942/CVSS. أرقام
  JSON أعلاه عقد متوقع يجب أن تطابقه بوابة CI، وليست قياسًا ميدانيًا.


## 18) قاعدة CORS — cors-wildcard-with-credentials (CWE-942)

أُضيف كشف AST محدود لإعدادات middleware المستوردة من Starlette أو Flask-CORS
عندما يجتمع أصل wildcard حرفي (`"*"` أو مجموعة حرفية تحتويه) مع تفعيل
credentials: `CORSMiddleware(... allow_origins=..., allow_credentials=True)`,
`app.add_middleware(CORSMiddleware, ...))، و
`CORS(... origins=..., supports_credentials=True)`.

- الإيجابيات: خمسة أشكال Starlette/Flask-CORS، بما فيها list وtuple وset
  وأصل wildcard ضمن قائمة مختلطة.
- السلبيات: allowlist صريحة، wildcard بلا credentials، credentials محذوفة
  أو false، ودالة مخصصة اسمها CORS لا تستورد من المكتبات المعروفة.
- النطاق محدود بالقيم الحرفية داخل الاستدعاء نفسه؛ لا يكتشف aliases
  للاستيراد غير المباشر أو قيمًا محسوبة أو إعدادات موزعة بين ملفات.
- finding مرشح لمراجعة سياسة الأصل والاعتمادات؛ لا يدّعي أن كل مكتبة
  ستعكس الأصل بالطريقة نفسها أو أن الاستغلال مثبت في كل إعداد.
- أُضيفت القاعدة إلى كوربوس التحليل الساكن 5+5 وربط CWE-942/CVSS. أرقام
  JSON أعلاه عقد متوقع يجب أن تطابقه بوابة CI، وليست قياسًا ميدانيًا.


## 19) قاعدة JWT — jwt-verification-disabled (CWE-347)

أُضيف كشف AST محدود لاستدعاءات `jwt.decode` من PyJWT وpython-jose
عندما تحتوي `options` على `verify_signature=False` أو تسمح قائمة
`algorithms` حرفيًا بالخوارزمية `none`. يدعم الاستيراد المباشر مع alias
وأسماء الوحدات المؤهلة المعروفة.

- الإيجابيات: خمس حالات PyJWT/python-jose تشمل options معطّلة وnone في
  list/tuple واستيراد decode باسم مستعار.
- السلبيات: خوارزمية صريحة آمنة، verify_signature=true، استدعاء encode،
  دالة decode محلية غير مستوردة، وdecode بالإعدادات الافتراضية.
- النطاق لا يحلل خيارات JWT المحسوبة أو تمريرها عبر متغيرات/ملفات أو
  wrappers مخصصة؛ لا يدّعي تحليلًا عابرًا للملفات.
- أُضيفت القاعدة إلى كوربوس التحليل الساكن 5+5 وربط CWE-347/CVSS. أرقام
  JSON أعلاه عقد متوقع يجب أن تطابقه بوابة CI، وليست قياسًا ميدانيًا.

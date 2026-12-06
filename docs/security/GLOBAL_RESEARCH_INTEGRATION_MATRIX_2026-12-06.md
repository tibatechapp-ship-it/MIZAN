# MIZAN Global Research & Integration Matrix

**تاريخ الوثيقة:** 2026-12-06  
**خط الأساس الحي:** main عند a634d46f2a859657b6e68fcc91fcadb83ebb501f

## الغرض والحدود

تحويل البحث العالمي إلى قرارات هندسية قابلة للتدقيق: ما الذي نبنيه، وما الذي ندمجه، وما الذي نقيسه مقارنةً بمرجع مستقل، وما الذي نؤجله. هذه الوثيقة لا تعني أن كل أداة أو مجال أدناه مدمج أو مدعوم إنتاجياً.

## 1. قواعد الحوكمة

1. MIZAN هو المحرك وصاحب عقد النتائج والأدلة وسجل التغطية؛ الأدوات الخارجية مصادر نتائج وليست سلطة نهائية.
2. لا نعيد بناء محرك أو قاعدة بيانات ناضجة بلا فجوة مثبتة.
3. كل تكامل خارجي اختياري ومثبت الإصدار ومحدود الصلاحيات وقابل للتعطيل.
4. الفحص Read-only افتراضياً؛ لا تنفيذ لشيفرة المستودع المفحوص، ولا تثبيت تلقائي، ولا رفع للمصدر أو الأسرار.
5. لا تتحول نتيجة static إلى إثبات runtime reachability أو exploitability.
6. تحفظ النتيجة الأصلية ومصدرها وإصدار الأداة قبل التطبيع؛ لا حذف لحقول provenance.
7. الفشل أو غياب الأداة أو التقرير التالف أو انتهاء المهلة ينتج incomplete / exit 2، ولا يتحول إلى clean.
8. لا إصلاح تلقائي ولا merge ولا approval. أي تغيير يحتاج تفويضاً واضحاً ومراجعة بشرية.
9. MODEL-COUNCIL ليس dependency تشغيلية أو runtime أو CI إلزامية لـ MIZAN.

## 2. خط الأساس الحي

المراجعة الحية لـ main عند SHA أعلاه أظهرت:

- README يصف تسعة ماسحات ومسار full-scan، ومخرجات SARIF 2.1.0 وJSON وHTML، وفحص OSV وSBOM وGit وCI والوثائق.
- يوجد عقد استيراد SARIF إلى mizan.finding.v1 مع حفظ provenance، وموصل Semgrep اختياري موثق في docs/MEASUREMENT.md.
- يوجد قياس ذهبي Python وقواعد أمنية، مع توضيح صريح بأن أرقام JS/TS المكافئة غير منشورة بعد.
- توجد وثائق ROADMAP وARCHITECTURE وMEASUREMENT وBANDIT_PARITY وCOMPARISON وRULE_CATALOG وخطط بحث وتقييم تنافسي سابقة.
- توجد مراجع ATT&CK وD3FEND وATLAS؛ هذه طبقات إثراء وتصنيف وليست محركات كشف أو امتثال.
- README يصف مخزون أصول AI دون تحميل أو فك تسلسل الأوزان، وقواعد AI موجودة بالفعل. لا يعني ذلك تغطية شاملة لتطبيقات LLM والوكلاء.
- توجد طلبات دمج مفتوحة متخصصة. لا تُعامل تغييرات فروعها كجزء من main قبل دمجها: #78/#76/#75/#74/#73 لمسار Python المتدرج؛ #54/#53/#50 لمسار JS/TS؛ #49 لسجل القواعد؛ #47/#46 لأمن AI والأصول؛ #45 لتجربة Tree-sitter؛ #59 للموثوقية؛ #40 لعقود النتائج؛ #43 لسجل AST.
- HEAD الحالي اجتاز على GitHub ثلاثة workflows من نوع push: MIZAN CI وMIZAN Security Scan وMIZAN Automated Scan. هذا لا يثبت نجاح فروع PR المفتوحة ولا يعوض قياس corpus.

**قاعدة التحديث:** أعد جلب HEAD وPRs وworkflow runs قبل تغيير أي حالة. لا تنقل نتائج CI من SHA قديم إلى SHA جديد.


### G1 registry audit — current implementation finding

The current main tree already contains a canonical `src/mizan/rule_catalog.py`: 34 source-security identities (32 plugin-owned rules plus two dedicated AST emitters), alongside separate catalogs for 7 CI findings, 10 repository-health posture checks, and 5 dependency-inventory signals. This is not a missing-registry situation.

The audit did find a routing defect in the unified scanner: it selected only `plugin.rules`, which silently omitted the two registered AST emitters from unified security results. A dedicated correction is under review in PR #81; it keeps those emitters distinct from plugin-owned rules and updates ATT&CK/ATLAS coverage accounting. G1 remains **pending exact-head CI and human review** until that branch passes.

PR #49 is open/Draft but diverged and 85 commits behind current main; its approach adds AST emitters to the plugin tuple and must not be merged as-is. PR #43 targets a historical feature branch rather than main and requires a fresh port if its measurement ideas are reused. See `docs/security/G1_RULE_CATALOG_AUDIT_2026-12-06.md`.

## 3. مصفوفة المجالات والأدوات

الحالة: موجود = تنفيذ/عقد موثق في main؛ جزئي = تغطية محدودة معلنة؛ مرشح = تكامل لم يثبت؛ مؤجل = ينتظر بوابته.

| المجال | الأدوات والمراجع المرشحة | قرار MIZAN | الحالة عند خط الأساس | بوابة القبول |
|---|---|---|---|---|
| Python SAST | AST الداخلي، CodeQL، Semgrep، Bandit | Build للمنطق المميز؛ Compare | موجود مع عمل تحليل متدرج مفتوح | golden corpus وFP-intent وقياس لكل قاعدة |
| JS/TS/TSX | CodeQL، Semgrep، Tree-sitter | Build تدريجي محافظ؛ Compare مستقل | تجريبي وPRs مفتوحة؛ ليس دعماً دلالياً شاملاً في main | corpus مستقل وtruth set وحدود syntax/scope |
| Go | gosec، CodeQL، Semgrep | Compare أولاً ثم Build للفجوات المقاسة | أنماط محدودة؛ لا ادعاء محلل دلالي | corpus Go مستقل |
| Java/Kotlin | CodeQL، Semgrep، OWASP Benchmark | Integrate/Compare قبل بناء analyzer | تحليل كود إنتاجي غير مثبت | benchmark وترخيص ونطاق |
| PHP/Ruby/Rust/C/C++ | CodeQL، Semgrep وأدوات تخصصية | دراسة حسب الحاجة | غير مثبتة كدعم دلالي شامل | قرار لغة مستقل وcorpus |
| Secrets | Gitleaks، TruffleHog، detect-secrets | Integrate اختياري بعد مراجعة الخصوصية | ماسح داخلي موجود؛ التاريخ ليس افتراضياً | fixtures آمنة وredaction وno-upload |
| SCA / Advisories | OSV-Scanner، Grype، Dependency-Track | OSV قائم؛ قارن lockfile coverage | موجود جزئياً؛ فجوات lockfiles موثقة | lockfile matrix وprovenance وoffline/failure tests |
| SBOM | Syft، CycloneDX، SPDX | Build export داخلي + Compare schema | SBOM موجود؛ ترقية الصيغة خلف القياس | تحقق schema الرسمي ومخرج حتمي |
| Supply Chain | Scorecard، SLSA، Cosign، GUAC | Integrate بيانات موثقة | جزئي/مرجعي | تحقق المصدر والتوقيع والإصدار والرخصة |
| GitHub Actions / CI | actionlint، zizmor | Integrate/Compare اختياري | ماسح CI موجود | عينات workflows ونسخ مثبتة وعدم التنفيذ |
| IaC / Cloud | Checkov، KICS، Trivy | Integrate قبل بناء محرك جديد | فجوة توسع | fixtures لكل صيغة وعدم اكتشاف credentials |
| Containers | Trivy، Grype، Hadolint | Integrate اختياري | فجوة توسع | أوضاع image/filesystem محددة وعدم سحب صور تلقائياً |
| Kubernetes | Kubescape، kube-linter، Falco | تأجيل وفصل static عن runtime telemetry | غير مثبت | مصدر بيانات وعزل runtime واضحان |
| API | ZAP، Nuclei، Schemathesis | Adapter منفصل للديناميكي | غير مثبت | تفويض الهدف وstaging وrate limits |
| Mobile | OWASP MASVS/MASTG، MobSF | ربط متطلبات + فحص محدود | غير مثبت | corpus Android/iOS وعدم ادعاء runtime |
| Crypto / DB / Privacy | CWE، ASVS وأدوات تخصصية | Build بعد تحديد حالات قابلة للكشف | تغطية جزئية | corpus إيجابي/سلبي وسياق إطار |
| AI / LLM / Agents | OWASP LLM Top 10، MITRE ATLAS، InjecAgent، CyberSecEval | قواعد ساكنة ضيقة + benchmark مستقل | قواعد ومخزون AI جزئيان | مصدر/أداة/بالوعة وحدود تدفق وسيناريوهات injection |
| Governance / Compliance | OWASP ASVS، CWE، NIST SSDF، MASVS | Build mapping layer لا ادعاء امتثال | مرجعيات جزئية | versioned control mapping + evidence trace |

## 4. قرار الأدوات

| القرار | متى يستخدم | أمثلة |
|---|---|---|
| Build | قدرة تميز المحرك أو عقد لا توفره الأدوات | evidence contract، coverage ledger، fail-closed semantics، rule provenance |
| Integrate | أداة متخصصة ناضجة | OSV وSemgrep الحاليان؛ مرشحو Trivy/Gitleaks/actionlint |
| Compare | قياس مستقل | CodeQL وSemgrep وBandit وOWASP Benchmark |
| Defer | لا corpus أو تكلفة/مخاطر أعلى من القيمة | DAST وFalco وبعض Mobile/Cloud |
| Reject | خرق الخصوصية أو الترخيص أو السلامة أو تكرار بلا قيمة | رفع المصدر افتراضياً، إخفاء الفشل، تنفيذ كود الهدف |

لا تعتمد أداة قبل تسجيل الاسم والإصدار والرابط الرسمي والترخيص وchecksum عند التوزيع الثنائي وطريقة التشغيل والصلاحيات والبيانات الخارجة ومخرجاتها وسلوك الفشل ودعم offline وتاريخ آخر تحقق.

## 5. المعمارية المستهدفة

1. Scan Orchestrator يحدد النطاق والماسحات والحدود.
2. Native MIZAN Engine للمحللات والقواعد الأصلية.
3. External Adapters اختيارية لا تعمل إلا عند طلبها وتوفرها.
4. Raw Result Vault يحفظ خرج الأداة الأصلي وبصمته دون تعديل.
5. Normalizer يحول النتائج إلى العقد الموحد مع حفظ الحقول الأصلية.
6. Evidence / Provenance يحفظ المصدر والإصدار والملف والموقع والبصمة والدليل وحدود الاستنتاج.
7. Risk & Coverage يعرض severity وconfidence وreachability وimpact وpriority منفصلة مع حالة التغطية.
8. Reports / Ledger يقدم JSON وSARIF وHTML وسجل قرارات قابل للتدقيق.

لا يحق للـ Normalizer تخمين severity أو confidence أو CWE عند غيابها؛ تستخدم unknown وتُحفظ القيمة الأصلية.

## 6. حالات النتائج والتغطية

- detected: تحقق شرط الكشف.
- not_detected: لم ترصد القاعدة نتيجة ضمن النطاق المفحوص.
- not_assessed: لم يجر تقييم المجال.
- unknown: الدليل غير كافٍ للحسم.
- not_applicable: المجال غير منطبق.
- coverage_gap: ملف أو صيغة أو لغة أو سياق لم يُحلل.
- incomplete: الماسح فشل أو انتهت مهلته أو كان تقريره غير صالح.

غياب finding لا يساوي clean إلا إذا اكتمل النطاق المعلن وتحققت الماسحات المطلوبة.

## 7. خطة التنفيذ وبوابات الخروج

| المرحلة | النطاق | المخرجات | بوابة الخروج |
|---|---|---|---|
| G0 Baseline | إعادة فحص HEAD وPR/CI والملفات والقواعد | baseline مؤرخ وبصمات المصدر | كل حالة مرتبطة بـSHA حي |
| G1 Registry & Contracts | سجل القواعد موجود؛ إصلاح مسار AST المنفصل قيد التحقق | rule catalog + unified routing + mapping coverage | 34/34 معرفاً قابلاً للتوجيه، mapping gaps = 0، CI على الرأس نفسه |
| G2 Language Quality | Python ثم JS/TS/TSX ثم Go حسب القياس | corpora وtruth sets ونتائج قابلة للتكرار | precision/recall/FPR/FNR لكل نطاق |
| G3 Core Security Packs | Secrets وSCA وCI/CD وIaC وContainers | adapters أو ماسحات مع fixtures | fail-closed وno-upload وversion pinning |
| G4 Specialized | API وMobile وAI وCloud وCrypto/Privacy | وحدات مستقلة وأدلة وحدود | target authorization وبيئة اختبار |
| G5 Governance | mappings وreports وledger وrelease pack | سجل تغطية وإصدار | مراجعة بشرية وبوابات CI على SHA نفسه |

توضع المدد بعد G0 فقط؛ لا تتحول تقديرات البحث إلى تعهدات قبل معرفة حجم التغييرات والتبعيات.

## 8. مؤشرات القياس

- Precision وRecall لكل قاعدة ولكل لغة.
- FPR وFNR مع تعريف المقام.
- أعداد الإيجابيات والسلبيات الذهبية وحالات الحدود.
- نسبة القواعد المنفذة من القواعد المنطبقة.
- الملفات واللغات والإصدارات التي فُحصت والتي تخطيت وأسباب التخطي.
- evidence completeness وprovenance completeness.
- deterministic rerun / reproducibility.
- زمن كل ماسح وموارده.
- حالات incomplete وأسبابها.
- اختلافات الأدوات على corpus واحد؛ الاتفاق ليس حقيقة أرضية.

لا يُعلن هدف 95% شامل. أي عتبة جودة تحدد corpus واللغة والقواعد وإصدار المحرك قبل القياس.

## 9. سياسة الاعتماديات والتراخيص

- لا تضف مكتبة runtime لمجرد benchmark أو adapter اختياري.
- استخدم optional extras أو أدوات خارجية مثبتة الإصدار عند الحاجة.
- لا تشغّل binary أو package غير موثوق من المستودع المفحوص.
- لا تسمح بالاتصال الشبكي إلا لوظيفة معلنة ومفعّلة، مع offline mode وcache وسياسة فشل.
- وثّق تراخيص الأدوات والقواعد والبيانات قبل إعادة توزيعها أو تضمينها.
- افصل corpus عن بيانات التشغيل ولا تضمّن أسراراً أو بيانات شخصية.

## 10. سجل المصادر المرجعية

| المصدر | الغرض | الاستخدام |
|---|---|---|
| CodeQL | تحليل دلالي وقواعد مخصصة | مقارنة لا ادعاء تكافؤ |
| Semgrep / Opengrep | قواعد نمطية وسياقية | Adapter اختياري أو مقارنة |
| OSV / OSV-Scanner | ثغرات الاعتماديات | advisories وlockfile coverage |
| Trivy / Grype | filesystem/container/SBOM/misconfiguration | تقييم Adapter حسب النطاق |
| Gitleaks / TruffleHog | الأسرار | مقارنة حساسية ودقة مع redaction |
| actionlint / zizmor | GitHub Actions | مقارنة قواعد CI |
| Syft / CycloneDX / SPDX | SBOM | schema interoperability |
| OWASP Benchmark / NIST SARD / Juliet | مجموعات اختبار | ground truth وفق الترخيص |
| CWE / OWASP ASVS / MASVS / API Top 10 / LLM Top 10 | تصنيف وضوابط | versioned mappings |
| NIST SSDF / MITRE ATLAS | الحوكمة ومخاطر AI | mapping مرجعي لا ادعاء امتثال |

لا تسجل نسخة أو عدد قواعد أو ميزة منافس دون رابط رسمي وتاريخ تحقق. الأرقام التسويقية لا تدخل مقارنة الأداء. كل corpus خارجي يحتاج مراجعة ترخيص وإسناد قبل تخزينه أو إعادة توزيعه.

## 11. شروط إعلان الإنجاز

لا تُغلق الخارطة بمجرد إنشاء الوثائق أو فتح PR. تعلن كل مرحلة منفذة فقط عند وجود كود/اختبار أو وثيقة تنفيذية محددة، وSHA للمراجعة، ونجاح CI على SHA نفسه، ونتائج benchmark عند ادعاء الدقة، وحدود معلنة، ومراجعة بشرية.

**الحالة عند الإنشاء:** وثيقة قرار وخطة تكامل؛ ليست إثباتاً لتنفيذ المجالات أو تشغيل الأدوات المرشحة.

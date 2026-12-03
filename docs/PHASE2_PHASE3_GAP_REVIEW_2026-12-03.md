# مراجعة الفجوات التنفيذية: تعدد اللغات وأمن تطبيقات الذكاء الاصطناعي

**تاريخ المراجعة:** 2026-12-03  
**قاعدة المراجعة:** `main` عند `3ad1cd48529f96ec84fb7f37b23fe3ebf0a7f892`  
**الغرض:** تحويل توصيات التقييم الخارجي إلى خريطة تنفيذ مرتبطة بالكود الموجود، دون إعادة بناء الموجود أو وصف المرجعيات التصنيفية بأنها محركات كشف.

## 1. حدود المراجعة

هذه مراجعة ساكنة لمحتوى `main` والوثائق والملفات المشار إليها. لا تدّعي تشغيل الاختبارات أو إجراء benchmark جديد أو إثبات جودة الكشف على مستودعات خارجية. حالات «موجود» أدناه تعني وجود تنفيذ/وثيقة في الشجرة، لا إثباتاً مستقلاً لدقته التشغيلية.

القرارات الثابتة:
- MIZAN مستقل عن MODEL-COUNCIL؛ ملف تدقيق MODEL-COUNCIL في CI ليس تبعية تشغيلية للمحرك.
- الفحص للقراءة فقط افتراضياً؛ لا تنفيذ لكود المستودع أثناء التحليل.
- لا إصلاح تلقائي دون موافقة صريحة وبوابة العزل والتحقق القائمة.
- لا تُرفع الثقة أو قابلية الوصول أو الشدة اعتماداً على نمط ساكن وحده.
- لا تدخل قاعدة جديدة الإصدار المستقر قبل corpus إيجابي/سلبي وبوابة FP وتوثيق حدودها.

## 2. الخلاصة التنفيذية

| المجال | ما ثبت وجوده في main | ما لم يثبت/الفجوة |
|---|---|---|
| تحليل Python | محلل AST في `src/mizan/analyzer.py`، ومجموعة ذهبية ثابتة في `tests/benchmark/test_measurement_gate.py` | لا توجد في هذه المراجعة نتيجة تشغيل جديدة للمجموعة |
| JS/TS | توجد قواعد/مسارات تحليل سطري ضمن المحلل العام، وخطة بوابة JS/TS في `docs/ROADMAP.md` | لا توجد مجموعة ذهبية JS/TS مماثلة ولا AST متعدد اللغات مثبت |
| Go | توجد تغطية أنماطية لبعض الحالات، ومنها إصلاح إسناد `:=` الموثق في ROADMAP | لا يوجد ما يثبت محلل Go بنيوياً أو corpus دقة خاصاً به |
| Java/PHP | تظهر بعض معلومات الأنظمة البيئية في ماسح الاعتماديات | لا يثبت ذلك تحليل كود Java/PHP أمنياً |
| Tree-sitter | لا توجد مجموعة اختيارية له في `pyproject.toml` | لم يُحسم كاعتماد أو كخيار معماري؛ يلزم spike مقارن قبل القرار |
| أسرار AI وتحميل النماذج | قواعد موجودة مثل `hf-trust-remote-code` و`hf-unpinned-download` و`torch-unsafe-load` ضمن عائلات Python | لا تمثل وحدها تغطية أمن تطبيقات LLM والوكلاء |
| مرجعيات AI | `src/mizan/atlas_ref.py` يربط قواعد/نتائج بمرجع MITRE ATLAS ووسائل التخفيف | الطبقة تصنيفية/عرضية فقط؛ لا تضيف كشفاً ولا تمنع هجوماً |
| ATT&CK/D3FEND | وحدات مرجعية موجودة | إثراء مرجعي وليس محرك كشف أو امتثال |
| Taint | `src/mizan/taint.py` يطبق PoC محدوداً داخل الملف، ومذكور في ROADMAP | لا يوجد تتبع عام عبر الملفات أو عبر أطر/لغات متعددة مثبت |
| القياس | `docs/MEASUREMENT.md` وبوابات الاختبارات و`docs/security/notes/2026-11-30_p1_gate_memo.md` | القياسات المنشورة مرتبطة بعينات ونطاقات محددة؛ لا تعمم على لغات لم تقاس |

**النتيجة:** المشروع ليس خالياً من أمان AI أو من خطة تعدد اللغات. لديه قواعد لتحميل النماذج، وطبقة ATLAS مرجعية، وبوابة P1 للغات غير Python. الفجوة الحقيقية هي الانتقال من قواعد/مرجعيات جزئية إلى تحليل بنيوي وتدفق بيانات قابلين للقياس في JS/TS، ثم Go، وإلى كشف سياقي لتدفقات تطبيقات LLM والوكلاء.

## 3. خريطة الملفات وإعادة الاستخدام

### 3.1 محرك التحليل والقياس

| الملف | الدور الحالي الذي تدعمه الشجرة | قرار التطوير |
|---|---|---|
| `src/mizan/analyzer.py` | المحلل المركزي؛ Python AST أعمق من المسارات السطرية للغات الأخرى | لا تستبدله. أضف واجهة تحليل/لغة تدريجياً مع اختبارات تكافؤ |
| `src/mizan/taint.py` | إثبات تدفق محدود داخل الملف | أعد استخدام مفهوم source/sink وحدود الدليل؛ لا تصفه بأنه interprocedural |
| `src/mizan/reachability.py` | وسم قابلية استيراد/وصول للتبعيات ضمن حدود موثقة | لا تخلط imported مع runtime-reachable |
| `src/mizan/plugins.py` | سجل Plugins وقوائم قواعدها | ليس Rule Registry كاملاً ولا سجل تقييم قواعد حي |
| `tests/benchmark/test_measurement_gate.py` | corpus ثابت لقواعد Python الحالية | حافظ عليه كخط أساس؛ لا تستخدمه مقاماً لتغطية لغات أخرى |
| `docs/MEASUREMENT.md` | منهجية وأرقام قياس منشورة | أضف قياسات كل لغة/عائلة بإصدارات وعينات منفصلة |
| `docs/ROADMAP.md` | يتضمن بوابة P1 متعددة اللغات وموجات AI/مرجعيات | حدّثه بعد قبول نتائج كل موجة، لا تستبدله بخطة موازية |

### 3.2 الذكاء الاصطناعي والاستخبارات المرجعية

| الملف | الموجود | الحد |
|---|---|---|
| `src/mizan/atlas_ref.py` | بيانات ATLAS المثبتة ومراسيم التخفيف وعلاقات provenance | مرجع تصنيفي؛ ليس محلل prompt أو agent |
| `src/mizan/attack_ref.py` | ربط تصنيفي بقواعد ATT&CK | لا يثبت استغلالاً ولا وصولاً |
| `src/mizan/d3fend_ref.py` | مرجع دفاعي فوق تقنيات مصنفة | لا يطبق الضوابط |
| `src/mizan/intel_verify.py` | تحقق استخباراتي من المعرفات والمصادر | ليس فحصاً لسلوك تطبيق LLM |
| `src/mizan/analyzer.py` | قواعد Python ذات صلة بتحميل النماذج/التنفيذ/الأسرار | لا تغطي سلسلة prompt→tool→sink بصورة عامة |

لم يظهر في شجرة `src/mizan/` ملف مخصص باسم AI security أو MCP analyzer؛ لا يعني ذلك استحالة وجود قواعد جزئية في المحلل، بل يعني أن محركاً متخصصاً مستقلاً لم يثبت في هذه المراجعة.

## 4. المسار A — تعدد اللغات

### A0 — تجربة المحللات قبل اعتماد Tree-sitter

**المخرجات:** مذكرة قرار قصيرة، نموذج أولي غير مشحون، وقياس على corpus JS/TS حقيقي ومثبت.

قارن:
1. Tree-sitter grammar لكل لغة مقابل أي parser بديل ناضج.
2. دقة استخراج العقد والنطاقات ومواقع المصدر على ملفات صحيحة ومعطوبة.
3. التوافق مع Python 3.11–3.15، حجم wheel، دعم Android/Termux إن كان ضمن أهداف التوزيع، زمن التحليل والذاكرة.
4. التراخيص وسلسلة توريد grammars وتثبيت إصداراتها وبصماتها.
5. سلوك الفشل: parse-error/incomplete، لا fallback صامت إلى regex مع ادعاء AST.

**بوابة القرار:** لا تضف Tree-sitter إلى الاعتماديات الأساسية. إن فاز القياس، أضفه في extra اختيارية منفصلة مثل `polyglot` بعد مراجعة التراخيص وحجم الحزم.

### A1 — عقد AST موحد

ابدأ بواجهة صغيرة لا تفرض تعقيداً عاماً:
- `LanguageAdapter`: كشف اللغة، تحليل الملف، وإرجاع parse status.
- `SourceSpan`: مسار نسبي آمن، offsets/line-column.
- `NodeView`: نوع العقدة، الاسم/النص، الأبناء الضروريون فقط.
- `Symbol/Scope`: تعريفات محلية، imports، aliases، وحدود الدالة/الفئة.
- `ParseOutcome`: parsed / partial / unsupported / failed مع أسباب.

لا تنشئ abstraction لكل parser feature قبل وجود قاعدة تحتاجها. احتفظ بمسار Python الحالي كمرجع تكافؤ.

### A2 — JS/TS أولاً

النطاق الأول المقترح:
- مصادر: request/query/body/headers، input APIs، بيانات الشبكة، ونتائج LLM عند تحديد SDK/API بصورة موثقة.
- sinks: SQL، shell/process، filesystem/path، template/HTML، dynamic evaluation.
- حواجز: parameterized queries، escaping/sanitization المعروفة، schema validation، allowlists، authorization checks.
- تدفق داخل الدالة أولاً؛ interprocedural فقط بعد بناء جدول الرموز والاستدعاءات.

**قبول:** corpus مجمد، إيجابيات وسلبيات وحدية، قياس precision/recall لكل قاعدة، اختبار parse failures، مقارنة نتائج المحلل القديم والجديد، وقياس وقت/ذاكرة. الهدف الأولي 95% precision على corpus المعلن ليس ضماناً ميدانياً ولا بديلاً عن recall.

### A3 — Go ثم Java/PHP

- Go بعد JS/TS، مع اختبار short declarations `:=` وinterfaces وmethod sets وpackages.
- Java بعد اختيار parser وتحديد دعم Maven/Gradle منفصلاً عن تحليل الكود.
- PHP بعد دعم namespaces وtraits وdynamic calls بحدود صريحة.
- لا يعلن أي دعم لغوي إلا باسم المستوى: inventory / lexical / AST / intra-procedural / interprocedural.

## 5. المسار B — AI Threat Defense

قسّم الكشف حسب سلسلة البيانات لا حسب أسماء المنتجات:

| الموجة | السطح | أمثلة مصادر | sinks/حدود حساسة | ما لا يكفي وحده |
|---|---|---|---|---|
| B1: AI assets/secrets | SDKs ومفاتيح ومراجع النماذج | env/config/model IDs/URLs | تسريب مفاتيح، تحميل artifacts غير موثوقة | وجود كلمة openai أو اسم نموذج |
| B2: prompt construction | تجميع تعليمات ومحتوى خارجي | user input، documents، web retrieval، tool output | دمج غير موثوق في سياق تعليمات دون فصل/وسم/سياسة | وجود كلمة prompt أو string formatting |
| B3: model output to action | مخرجات النموذج | response/content/tool arguments | eval/exec/subprocess/SQL/filesystem/network | استدعاء subprocess ثابت غير متأثر بمخرج النموذج |
| B4: agents/MCP | تعريف الأدوات والصلاحيات | tool schemas، server config، auth context | أدوات واسعة، غياب authorization/validation، عبور حدود الثقة | مجرد وجود MCP أو tool-calling |
| B5: model supply chain / AI-BOM | تنزيل الأوزان والـ datasets والمزودون | model registry/Hub URLs/checkpoints | remote code، pickle، mutable refs، provenance ناقص | مجرد وجود ملف .safetensors أو اسم Hugging Face |

### متطلبات التنفيذ

1. ابدأ بقواعد أصول/تحميل النماذج التي يمكن إثباتها من AST، ثم أضف قواعد تدفق سياقي.
2. عرف مصادر وsinks وsanitizers لكل SDK مدعوم مع إصدارات موثقة؛ لا تخمّن APIs.
3. كل finding يوضح مسار البيانات الذي ثبت، والروابط التي لم يمكن تتبعها، وهل الدليل ساكن فقط.
4. لا تصف prompt injection كاستغلال مؤكد إذا كان الدليل مجرد إدراج نص؛ استخدم candidate/needs-review حتى يثبت مسار الثقة والسياق.
5. تعامل مع tool output كمدخل غير موثوق؛ وميّز بين validation وauthorization وhuman approval.
6. AI-BOM جرد provenance فقط، ولا يدعي سلامة النموذج أو صحة البيانات.
7. استخدم ATLAS كتصنيف/مرجع بعد وجود finding؛ لا تجعل المطابقة التصنيفية تولّد finding أو ترفع severity.

## 6. ترتيب التنفيذ وبوابات التسليم

| المرحلة | التغيير | الملفات المرشحة | بوابة القبول |
|---|---|---|---|
| 0 | تثبيت baseline ومراجعة PR #43 | PR metadata، analyzer، rule registry branch | تحديد قاعدة الدمج وعدم خلط PR #43 مع main |
| 1 | JS/TS parser spike | `src/mizan/languages/` (جديد)، scripts/benchmarks (جديد) | تقرير parser/grammar/license/performance |
| 2 | AST adapter + corpus | analyzer adapters، tests/languages/js_ts | تكافؤ، parse failure، precision/recall |
| 3 | AI assets/model loading | analyzer rules + tests/rules/fixtures | قواعد مستقلة ذات positive/negative corpus |
| 4 | prompt→action intra-function | taint engine + SDK source/sink catalog | مسار دليل قابل لإعادة الإنتاج وحواجز سلبية |
| 5 | agent/MCP config | scanner متخصص + schemas/tests | لا finding بمجرد وجود MCP؛ تحقق الصلاحيات والمعاملات |
| 6 | Go adapter | language adapter + corpus | بوابة الدقة والأداء نفسها |
| 7 | Java/PHP | adapters + corpus | لا إعلان دعم قبل البوابة |

كل مرحلة تُنفذ في فرع مستقل من `main` حديث، وPR منفصل. لا دمج تلقائي، ولا تعديل لسلوك القواعد القائمة دون تكافؤ.

## 7. قرارات غير معتمدة بعد

- Tree-sitter: **قرار معلّق على تجربة قياس**، وليس اعتماداً.
- ترتيب JS/TS قبل Go: **ترتيب مقترح** بسبب القيمة المتوقعة، ويثبت بالـ corpus.
- نسبة 95%: **هدف قبول أولي للعينة**، لا ادعاء دقة عامة.
- 100 مستودع AI: **حملة تقييم لاحقة** بعد استقرار القواعد، مع تصنيف يدوي معلن.
- دعم MCP: **غير مثبت حالياً**؛ يتطلب جرد schemas/configs وSDKs أولاً.
- # nosec: لا يُعاد تعريف سلوكه ضمن هذه الموجة؛ أي توافق Bandit يظل قراراً مستقلاً موثقاً في BANDIT_PARITY.

## 8. ما لم يُنفذ في هذه المراجعة

- لم تُضف قاعدة كشف جديدة.
- لم تُضف Tree-sitter أو أي تبعية.
- لم تُعدل ملفات المحرك أو شدة النتائج.
- لم تُشغّل الاختبارات أو benchmarks.
- لم يُدمج PR #43 أو أي PR آخر.
- هذه الوثيقة تحليل فجوات وخطة موجات؛ لا تمثل اكتمال المسارين.

## 9. مصادر داخل المستودع

- `docs/ROADMAP.md`
- `docs/COMPARISON.md`
- `docs/BANDIT_PARITY.md`
- `docs/MEASUREMENT.md`
- `docs/security/COMPETITIVE_EVALUATION_DEV_PLAN_2026-12-01.md`
- `docs/security/notes/2026-11-30_p1_gate_memo.md`
- `src/mizan/analyzer.py`
- `src/mizan/taint.py`
- `src/mizan/reachability.py`
- `src/mizan/plugins.py`
- `src/mizan/atlas_ref.py`
- `src/mizan/attack_ref.py`
- `src/mizan/d3fend_ref.py`
- `src/mizan/intel_verify.py`
- `pyproject.toml`
- `tests/benchmark/test_measurement_gate.py`

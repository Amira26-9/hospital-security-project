# Security Documentation — City Hospital Appointment Portal

**المؤسسة / الفكرة:** موقع مستشفى (City Hospital) لحجز مواعيد الأطباء. المريض يسجّل ويدخل، يدوّر على دكتور، يشوف جدوله، ويحجز ميعاد. الطبيب يشوف مرضاه ويكتب ملاحظات طبية.

**التقنيات:** Python + Flask + SQLite. المشروع مكتوب نسختين: `app_vulnerable.py` (فيها ثغرات عن قصد للتعلّم) و`app_secure.py` (النسخة المؤمّنة).

> كل الفحص والهجمات في المستند ده اتعملت على نسخة محلية على الجهاز (127.0.0.1) لأغراض تعليمية.

---

## 0. الروابط (Links)

| العنصر | الرابط |
|---|---|
| كود المصدر (GitHub) | https://github.com/Amira26-9/hospital-security-project |
| تسجيل الجزء العملي (Google Drive) | [فولدر الفيديوهات](https://drive.google.com/drive/folders/12hSUBb8ZSmgMT2lfiU114hlEbNI3ppOL?usp=sharing) — [فيديو Burp Suite](https://drive.google.com/file/d/1maLRc9QprcliNvo1lUoHzQOl3vZF11ch/view?usp=sharing) |
| تقرير الفحص قبل (ZAP Before) | `evidence/zap_before_vulnerable.html` |
| تقرير الفحص بعد (ZAP After) | `evidence/zap_after_secure.html` |

---

## 1. الأصول (Assets)

الحاجات اللي بنحميها في التطبيق:

| # | Asset | النوع | ليه مهم |
|---|---|---|---|
| A1 | بيانات دخول المستخدمين (username/password) | سرّية | لو اتسربت، حد يدخل بحساب غيره |
| A2 | بيانات المرضى والحجوزات (notes, dates) | سرّية + خصوصية | بيانات صحية حسّاسة |
| A3 | الملاحظات الطبية (medical notes) | سرّية + سلامة | يكتبها الطبيب بس، وتتقري بس |
| A4 | جلسة المستخدم (session cookie) | سرّية + سلامة | سرقتها = انتحال شخصية |
| A5 | جدول المواعيد والحجز | سلامة + توافر | التلاعب بيه يفسد النظام |
| A6 | قاعدة البيانات كلها | سرّية + سلامة | الهدف النهائي لأي مهاجم |
| A7 | سجل الأحداث (audit log) | سلامة | إثبات مين عمل إيه |

---

## 2. الأدوار والصلاحيات (Roles) وربطها بالصفحات والأصول

دورين: **Patient** و**Doctor**، وزائر مش مسجّل (Guest).

| الصفحة / الـ Route | Guest | Patient | Doctor | الأصول اللي بتلمسها |
|---|---|---|---|---|
| `/` , `/search` , `/doctors/<id>` | ✅ | ✅ | ✅ | معلومات عامة عن الأطباء |
| `/register` , `/login` | ✅ | — | — | A1 |
| `/dashboard` | ❌ | ✅ (حجوزاته هو) | ✅ | A2 |
| `/book` | ❌ | ✅ | ✅ | A5 |
| `/appointment/<id>` | ❌ | ✅ (بتاعه بس) | ✅ (مرضاه بس) | A2, A3 |
| `/appointment/<id>/cancel` | ❌ | ✅ (بتاعه بس) | ❌ | A5 |
| `/appointment/<id>/note` | ❌ | ❌ | ✅ (مرضاه بس) | A3 |
| `/doctor` | ❌ | ❌ | ✅ | A2 |
| `/logout` | ❌ | ✅ | ✅ | A4 |

**قاعدة الصلاحية:** الدخول (authentication) بيتحقّق بـ `login_required`، والدور (authorization) بـ `login_required(role="doctor")`، وملكية السجل بـ `get_appointment()` اللي بيرجّع 403 لو مش صاحب الحجز ولا دكتوره.

---

## 3. الهجمات المحتملة (Threat List)

| # | الهجوم | الأصل المستهدف | الصفحة | الخطورة |
|---|---|---|---|---|
| T1 | SQL Injection | A1, A6 | `/login`, `/search` | High |
| T2 | IDOR (الوصول لسجل غيرك بالرقم) | A2, A3 | `/appointment/<id>` | High |
| T3 | Broken Access Control / Forced Browsing | A2 | `/doctor` | High |
| T4 | Stored XSS | A4 | notes في `/doctor`, `/appointment` | Medium |
| T5 | CSRF | A5 | أي POST | Medium |
| T6 | Brute Force على الباسورد | A1 | `/login` | Medium |
| T7 | Plaintext passwords | A1, A6 | قاعدة البيانات | High |
| T8 | Weak/guessable session key | A4 | الجلسة | High |
| T9 | Parameter Tampering (تاريخ/دكتور) | A5 | `/book` | Medium |
| T10 | Information disclosure (رسائل الخطأ + نسخة السيرفر) | A6 | كل الصفحات | Low |
| T11 | Sensitive data caching | A2 | صفحات المرضى | Low |
| T12 | Clickjacking | A4 | كل الصفحات | Low |

---

## 4. الهجمات اللي اتنفّذت عمليًا (مع الإثبات)

الإثباتات كلها في مجلد `evidence/`. نفّذنا أكتر من هجومين (المطلوب هجومين على الأقل):

### الهجوم 1 — SQL Injection بـ sqlmap
- **الأداة:** sqlmap. **الهدف:** `/login` و`/search` في النسخة الضعيفة.
- **النتيجة:** الاتنين قابلين للحقن (SQLite)، واستخرجنا جدول `users` كامل بالباسوردات الصريحة.
- **الإثبات:** `evidence/01_sqlmap_login_vulnerable.txt` ، `evidence/03_sqlmap_search_vulnerable.txt` ، `evidence/02_sqlmap_dump_users.txt`.
- **على النسخة المؤمّنة:** `evidence/04_sqlmap_login_secure.txt` → *all tested parameters do not appear to be injectable*.

### الهجوم 2 — اعتراض وتعديل الطلبات (Intercept & Modify)
المبدأ زي ما بيتعمل في ZAP/Burp: نمسك الطلب ونغيّر قيمة ونبعته تاني. الإثبات في `evidence/05_intercept_modify.txt`:
- **IDOR:** مريض بيغيّر رقم الحجز لـ 2 → الضعيفة بترجّع بيانات مريض تاني (200)، المؤمّنة 403.
- **Forced browsing:** مريض بيطلب `/doctor` → الضعيفة 200، المؤمّنة 403.
- **Parameter tampering:** حجز بتاريخ قديم → الضعيفة بتقبله، المؤمّنة بترفض (409).

### فحص آلي بـ OWASP ZAP (Before / After)
- **Before:** `evidence/zap_before_vulnerable.html` → High=2, Medium=3, Low=4.
- **After:** `evidence/zap_after_secure.html` → High=0, Medium=0, Low=0.

### طريقة التكرار يدويًا في ZAP/Burp (للتسجيل)
1. ظبط المتصفح على بروكسي ZAP (127.0.0.1:8080) وفعّل Intercept.
2. اعمل login كـ patient1، افتح حجزك، وفي ZAP غيّر `/appointment/1` لـ `/appointment/2` واضغط Forward.
3. النسخة الضعيفة هتعرض بيانات مريض تاني، والمؤمّنة هترجّع 403.
4. كرّر مع طلب `/doctor`، ومع تعديل `date`/`doctor_id` في طلب `/book`.

---

## 5. استراتيجيات التصحيح (Mitigations) ومكانها في الكود

| الهجوم | الحماية | مكانها (app_secure.py) |
|---|---|---|
| T1 SQLi | Prepared Statements (علامات `?`) + `like()` لتهريب wildcards | `login`, `search` |
| T2 IDOR | فحص الملكية قبل العرض | `get_appointment()` |
| T3 Access Control | `login_required(role=...)` | `doctor`, `add_note` |
| T4 Stored XSS | Jinja auto-escape (شيلنا `|safe`) | `appt`, `doctor` |
| T5 CSRF | توكن سرّي في كل فورم + فحص قبل أي POST | `csrf_token`, `check_csrf` |
| T6 Brute Force | قفل 60 ثانية بعد 5 محاولات + حد لكل IP | `locked()` |
| T7 Plaintext pw | scrypt hashing | `generate_password_hash` |
| T8 Weak key | مفتاح عشوائي 32 بايت / من البيئة | إعداد `secret_key` |
| T9 Param Tampering | التحقق إن الميعاد متاح فعلًا + الدكتور/الساعة من DB | `book()` |
| T10 Info disclosure | رسائل خطأ عامة + إخفاء نسخة السيرفر | `show_error`, `QuietHandler` |
| T11 Caching | `Cache-Control: no-store` | `headers()` |
| T12 Clickjacking | `X-Frame-Options` + `frame-ancestors` | `headers()`, `CSP` |
| تكرار الحجز | UNIQUE INDEX في قاعدة البيانات | `upgrade()` |

---

## 6. تنبيهات ZAP الـ 3 المتبقية (اتحلّت)

| التنبيه | السبب | الحل |
|---|---|---|
| CSP Failure to Define Directive / Missing base-uri (Medium) | `base-uri`/`form-action`/`frame-ancestors` مش بيورثوا من `default-src` | اتكتبوا صراحةً في `CSP` |
| CSP style-src unsafe-inline (Medium) | كان في CSS جوه الـ HTML | اتنقل لـ `static/style.css` و`style-src 'self'` |
| Server Leaks Version Information (Low) | السيرفر بيكشف نسخة Werkzeug/Python | `QuietHandler` بيبعت `Server: web` |

---

## 7. الاختبارات الآلية

`test_security.py` بيقارن النسختين ويطبع عدد الاختبارات الناجحة في الآخر (دلوقتي **32/32**):
10 هجمات (بتنجح على الضعيفة وتفشل على المؤمّنة) + فحوصات الـ headers + فحوصات المزايا (الحجز، الإلغاء، القفل، الملاحظات الطبية، ترقية قاعدة بيانات قديمة).

---

## 8. حدود المشروع (Limitations)

- سيرفر تطوير (Flask dev server)؛ النشر الحقيقي محتاج سيرفر إنتاج + شهادة HTTPS موثوقة.
- القفل بالـ IP ممكن يتأثر لو في بروكسي قدّام التطبيق (محتاج `X-Forwarded-For` بحذر).
- مفيش تحقق إيميل أو استرجاع باسورد (خارج نطاق المشروع).

---

## 9. أعضاء الفريق

- Amira Mahmood Elwakil
- Sohaila Reda Shaalan
- Passant Mohamed Shahin
- Menna Shalaby Rabea
- Eman Abdullah Mohamed
- Safa Yousuf Abdelhalim
- Rahma Gaber Abbas

## 10. مسؤوليات الفريق (لازم تتأكدوا منها قبل المناقشة)

المطلوب نحسم مين عمل: **sqlmap** · **Intercept & Modify** · **Documentation** · **Recording** · **Presentation**.
الإثباتات في `evidence/`، ولينكات الفيديو في قسم الروابط.

# City Hospital: مشروع السيكيوريتي

```
pip install -r requirements.txt
python app_vulnerable.py      # النسخة الضعيفة: http://127.0.0.1:5000
python app_secure.py          # النسخة المؤمّنة: http://127.0.0.1:5001
python test_security.py       # مقارنة قبل وبعد (بيطبع عدد الاختبارات الناجحة في الآخر)
python app_secure.py log      # آخر 50 حدث في سجل الأحداث
```

- HTTPS على Windows CMD: `set HTTPS=1` وبعدها `python app_secure.py`، وافتح https://127.0.0.1:5001. تحذير المتصفح طبيعي لأن الشهادة محلية.
- لازم فولدر `static` يفضل جنب `app_secure.py`.
- لو عندكم `hospital_secure.db` القديمة، حطوها جنب الملف وهتترقّى لوحدها من غير ما تفقد بيانات.
- النسخة الضعيفة للتجربة على جهازك فقط.

حسابات التجربة:

| الحساب | النسخة المؤمّنة | النسخة الضعيفة |
|---|---|---|
| doctor1 | Doctor@123 | doctor123 |
| patient1 | Pass@1234 | pass123 |
| patient2 | Pass@5678 | pass456 |

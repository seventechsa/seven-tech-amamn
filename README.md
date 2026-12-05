# Seven Tech Amamn (`seven-tech-amamn` v2.2.0)

منصة وأداة تدقيق أمني دفاعي متكاملة قبل النشر (**Pre-Release Defensive Security Platform**) للمطورين ووكالات البرمجة — تعمل محلياً بالكامل (Privacy-First) دون رفع الكود المصدري لأي خادم خارجي، وبدون أي مكتبات خارجية.

## المكونات والوحدات (12 وحدة دفاعية)
1. **HTTP Passive Auditor (`http`):** فحص ترويسات الأمان و `Cookies` و `CORS` على `localhost` فقط.
2. **SAST + Python AST + Structural Lexer (`sast`):** فحص PHP / Python / JS / TS مع عزل التعليقات والنصوص الحرفية وتحليل السياق ودعم `// auditor-ignore`.
3. **Intra- & Cross-File PHP Taint (`taint`):** تتبع تدفق مدخلات المستخدم داخل دوال PHP وعبر الملفات (`Controller -> Service`).
4. **Laravel Auditor (`laravel`):** `$guarded = []`، `session.php`، `cors.php`، `throttle`، وأمن رفع الملفات.
5. **Multi-Framework Auditor (`frameworks`):** قواعد مخصصة لـ **Next.js** و **Express.js** و **Django** و **WordPress**.
6. **Authorization Auditor (`authz`):** كشف دوال التعديل والحذف المفتقدة لتحقق الصلاحيات (IDOR).
7. **Frontend Template Auditor (`frontend`):** فحص `@csrf` في Blade و `integrity` (SRI) في السكربتات الخارجية.
8. **SCA via OSV.dev (`sca`):** فحص `composer.lock` و `package-lock.json` و `requirements.txt` مع استخراج الخطورة والإصدار الآمن وتخزين مؤقت لمدة 24 ساعة.
9. **Production Readiness Profile (`prod`):** تدقيق صارم لإعدادات الإنتاج (`.env.production`, `php.ini`, `nginx.conf`).
10. **Project Hygiene (`hygiene`):** `.gitignore` و `.env` والملفات الحساسة المتروكة.
11. **Git History Secret Scanner (`git`):** كشف تسرب `.env` أو مفاتيح API في سجل Git (مع حجب القيم السرية).
12. **Infra & Custom Policy Rules (`infra` / `custom`):** فحص `.htaccess` و `Dockerfile` و `docker-compose.yml` وقواعد `.amamn.yml` المخصصة.

## التثبيت السريع
```bash
cd /Applications/MAMP/htdocs/seven-tech-amamn
pip install -e .
```

## مرجع الأوامر الكامل
```bash
# فحص جاهزية البيئة ودقة Benchmark
seven-tech-amamn doctor

# تهيئة مشروع جديد بملف .amamn.yml وقالب GitHub PR Gate
seven-tech-amamn init --path /path/to/project --with-ci

# فحص شامل قبل النشر مع تقرير White-Label (عربي/إنجليزي + PDF + ASVS + SARIF + PR Comment)
seven-tech-amamn scan \
  --path /path/to/project \
  --url http://localhost/my-app/public/ \
  --profile production \
  --company "Seven Tech" \
  --lang ar \
  --include-asvs \
  --record-history \
  --html-out report.html \
  --sarif-out report.sarif \
  --pr-comment-out pr-comment.md \
  --fail-on High

# معاينة وتطبيق الإصلاحات الآمنة تلقائياً (Auto-Fix Diff)
seven-tech-amamn fix --path /path/to/project
seven-tech-amamn fix --path /path/to/project --apply

# استخراج مصفوفة الصلاحيات وتوليد اختبارات أمان PHPUnit لـ Laravel
seven-tech-amamn matrix --path /path/to/laravel-app
seven-tech-amamn gen-tests --path /path/to/laravel-app --out tests/Feature/AmamnSecurityAuthorizationTest.php

# قائمة التحقق OWASP ASVS v4.0 وسجل الفحوصات ومحفظة المشاريع
seven-tech-amamn asvs --path /path/to/project
seven-tech-amamn history
seven-tech-amamn portfolio

# تشغيل لوحة التحكم التفاعلية المحلية (مع حماية اختيارية بـ API Key)
seven-tech-amamn ui --port 8787
seven-tech-amamn ui --port 8787 --api-key "your-team-secret"

# تشغيل القياس الأكاديمي (23 حالة)
seven-tech-amamn benchmark
```

## إضافة VS Code وقوالب CI/CD
- إضافة المحرر: `vscode-extension/`
- بوابة GitHub PR مع تعليق تلقائي ورفع SARIF: `templates/github-pr-gate.yml`
- النشر التلقائي على PyPI: `.github/workflows/publish-pypi.yml`

## تشغيل الاختبارات
```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

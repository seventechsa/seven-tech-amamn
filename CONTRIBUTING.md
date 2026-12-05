# المساهمة في Seven Tech Amamn (Contributing Guide)

نرحب بجميع المساهمات لإضافة قواعد دفاعية جديدة، تقليل الإنذارات الكاذبة، أو دعم أطر عمل إضافية!

## البدء السريع للمساهمين
```bash
git clone <YOUR_REPO_URL>
cd seven-tech-amamn
pip install -e .
PYTHONPATH=src python3 -W error::ResourceWarning -m unittest discover -s tests -v
```

## معايير قبول الـ Pull Requests
1. اجتياز جميع اختبارات الوحدة (`tests/test_suite.py`) دون أي `ResourceWarning`.
2. الحفاظ على دقة القياس الأكاديمي (`seven-tech-amamn benchmark`) بنسبة `F1 = 1.0`.
3. عدم إضافة اعتماديات خارجية إلزامية للنواة الأساسية (Python Standard Library Only).
4. الالتزام بالنهج **الدفاعي الصرف** (لا تُقبل أي أدوات استغلال أو حمولات هجومية).

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .access_matrix import extract_access_matrix, generate_laravel_security_tests
from .artifact_verifier import create_artifact_attestation, verify_artifact_attestation
from .asvs_checklist import evaluate_asvs_checklist
from .autofix import apply_proposals, generate_autofix_proposals
from .baseline import filter_against_baseline, save_baseline
from .benchmark import run_benchmark
from .coordinator import ScanRequest, scan as run_coordinator_scan
from .devtools import EXPLAIN_CATALOG, diff_scan_reports, explain_check, format_explain_text
from .engine import run_all_scanners
from .evidence_bundle import create_release_evidence_bundle, verify_release_evidence_bundle
from .history_store import HistoryStore
from .policy import PRESETS
from .registry import DEFAULT_REGISTRY
from .rule_packs import install_rule_pack, verify_rule_pack
from .monitor import run_passive_monitor
from .notifications import send_webhook_notification
from .onboarding import init_project, run_doctor
from .pr_comment import export_pr_comment
from .precommit import install_precommit_hook, scan_staged_files
from .reporting import (
    build_summary,
    exceeds_fail_threshold,
    export_html,
    export_sarif,
    export_svg_badge,
    format_console_summary,
)
from .sbom import audit_sbom_file, diff_sboms, export_sbom, generate_cyclonedx_sbom
from .threat_model import generate_threat_model
from .web_ui import run_web_ui


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seven-tech-amamn",
        description="Seven Tech Amamn — أداة التدقيق الأمني الدفاعي قبل النشر للمطورين",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # scan subcommand
    scan_p = subparsers.add_parser("scan", help="تشغيل الفحص الأمني الدفاعي على مشروع محلي أو رابط ")
    scan_p.add_argument("--path", help="مسار مجلد المشروع المحلي")
    scan_p.add_argument("--url", help="رابط محلي فقط ( / 127.0.0.1 / ::1)")
    scan_p.add_argument("--company", default="Seven Tech Amamn", help="اسم الشركة لتقارير White-Label HTML")
    scan_p.add_argument("--project-name", help="اسم المشروع للعرض في التقرير")
    scan_p.add_argument("--logo-url", help="رابط شعار الشركة لتقارير White-Label")
    scan_p.add_argument("--lang", choices=["ar", "en"], default="ar", help="لغة تقرير HTML (ar أو en)")
    scan_p.add_argument(
        "--profile",
        choices=["standard", "production"],
        default="standard",
        help="ملف التدقيق: standard (تطوير) أو production (جاهزية بيئة الإنتاج الصارمة)",
    )
    scan_p.add_argument("--format", choices=["text", "json"], default="text", help="صيغة المخرجات في الطرفية")
    scan_p.add_argument("--offline", action="store_true", help="تخطي الاستعلام عن OSV.dev")
    scan_p.add_argument("--strict-sca", action="store_true", help="إفشال فحص SCA (بخطورة High) إذا تعذر الوصول إلى OSV.dev")
    scan_p.add_argument("--strict", action="store_true", help="بوابة إصدار صارمة: تتطلب تغطية كاملة وتفشل عند خطأ كاشف أو تعذر OSV أو استثناء منتهي")
    scan_p.add_argument("--changed", dest="changed_ref", help="فحص تزايدي للملفات المتغيرة مقابل مرجع Git (مثل origin/main)")
    scan_p.add_argument("--jobs", type=int, default=4, help="عدد الخيوط المتوازية المحدودة (1-8، الافتراضي: 4)")
    scan_p.add_argument("--no-cache", action="store_true", help="تعطيل كاش SAST المحلي لكل ملف")
    scan_p.add_argument("--suppressions", help="مسار ملف الاستثناءات المحكومة (.amamn-suppressions.json)")
    scan_p.add_argument("--vex", help="مسار ملف OpenVEX لتبرير CVEs غير المؤثرة (not_affected)")
    scan_p.add_argument("--preset", choices=sorted(PRESETS.keys()), help="قالب جاهز (laravel-release | agency-report | ci-pr | student-learning)")
    scan_p.add_argument("--policy", dest="policy_path", help="مسار ملف Policy-as-Code (JSON/YAML)")
    scan_p.add_argument("--timeout", type=float, dest="timeout_seconds", help="مهلة قصوى للفحص بالثواني")
    scan_p.add_argument("--evidence-out", help="مسار توليد Release Evidence Bundle مختوم بـ SHA-256")
    scan_p.add_argument("--attestation", help="مسار ملف Artifact Attestation لربطه بحزمة الأدلة والتحقق من تطابق الـ commit")
    scan_p.add_argument("--release-version", default="unversioned", help="رقم الإصدار لتوثيقه في حزمة الأدلة")
    scan_p.add_argument("--skip-git", action="store_true", help="تخطي فحص سجل Git التاريخي")
    scan_p.add_argument("--baseline", help="مسار ملف خط الأساس لعرض المشكلات الجديدة فقط")
    scan_p.add_argument("--save-baseline", help="حفظ النتائج الحالية كملف خط أساس")
    scan_p.add_argument("--record-history", action="store_true", help="حفظ ملخص النتيجة (بدون الكود) في سجل SQLite المحلي")
    scan_p.add_argument("--db-path", help="مسار مخصص لقاعدة بيانات سجل الفحوصات SQLite")
    scan_p.add_argument(
        "--fail-on",
        choices=["Critical", "High", "Medium", "Low"],
        help="بوابة CI/CD: إرجاع exit code 2 عند وجود ملاحظة تساوي أو تفوق هذه الخطورة",
    )
    scan_p.add_argument("--json-out", help="مسار حفظ تقرير JSON")
    scan_p.add_argument("--html-out", help="مسار حفظ تقرير HTML")
    scan_p.add_argument("--sarif-out", help="مسار حفظ تقرير SARIF 2.1.0")
    scan_p.add_argument("--pr-comment-out", help="مسار حفظ تعليق Markdown جاهز لـ GitHub Pull Request")
    scan_p.add_argument("--badge-out", help="مسار حفظ شارة الأمان SVG Badge لتضمينها في README")
    scan_p.add_argument("--include-asvs", action="store_true", help="تضمين قائمة OWASP ASVS (مع التوقيعات المحفوظة) داخل تقرير HTML")
    scan_p.add_argument("--webhook-url", help="رابط Slack/Discord/Webhook لإرسال ملخص النتيجة (بدون الكود)")

    # fix subcommand
    fix_p = subparsers.add_parser("fix", help="معاينة أو تطبيق إصلاحات دفاعية آمنة تلقائياً (.htaccess / .gitignore / @csrf)")
    fix_p.add_argument("--path", required=True, help="مسار مجلد المشروع المحلي")
    fix_p.add_argument("--apply", action="store_true", help="تطبيق التعديلات المقترحة فعلياً (افتراضياً معاينة Diff فقط)")
    fix_p.add_argument("--backup", action="store_true", help="إنشاء نسخة احتياطية .amamn.bak قبل التعديل")

    # matrix subcommand
    mat_p = subparsers.add_parser("matrix", help="استخراج مصفوفة الصلاحيات والمسارات (Access Control Matrix) لمشروع Laravel")
    mat_p.add_argument("--path", required=True, help="مسار مجلد المشروع المحلي")

    # gen-tests subcommand
    gt_p = subparsers.add_parser("gen-tests", help="توليد اختبارات أمان PHPUnit تلقائياً للمسارات المحمية وقالب IDOR")
    gt_p.add_argument("--path", required=True, help="مسار مجلد المشروع المحلي")
    gt_p.add_argument("--out", help="مسار حفظ ملف الاختبار المولّد (اختياري؛ افتراضياً يطبع في الطرفية)")

    # asvs subcommand
    asvs_p = subparsers.add_parser("asvs", help="توليد قائمة تحقق OWASP ASVS الموجهة للمشروع")
    asvs_p.add_argument("--path", required=True, help="مسار مجلد المشروع المحلي")
    asvs_p.add_argument("--profile", choices=["standard", "production"], default="production")
    asvs_p.add_argument("--offline", action="store_true")

    # history subcommand
    hist_p = subparsers.add_parser("history", help="عرض سجل الفحوصات السابقة وتطور درجة الأمان (Metadata Only)")
    hist_p.add_argument("--limit", type=int, default=15, help="عدد الفحوصات المعروضة")
    hist_p.add_argument("--db-path", help="مسار مخصص لقاعدة بيانات سجل الفحوصات SQLite")

    # portfolio subcommand
    port_p = subparsers.add_parser("portfolio", help="عرض ملخص محفظة المشاريع متعددة المستودعات وتطور درجاتها")
    port_p.add_argument("--db-path", help="مسار مخصص لقاعدة بيانات سجل الفحوصات SQLite")

    # ui subcommand
    ui_p = subparsers.add_parser("ui", help="تشغيل لوحة التحكم المحلية (عربي RTL على 127.0.0.1 فقط)")
    ui_p.add_argument("--port", type=int, default=8787, help="المنفذ المحلي (الافتراضي: 8787)")
    ui_p.add_argument("--db-path", help="مسار مخصص لقاعدة بيانات سجل الفحوصات SQLite")
    ui_p.add_argument("--api-key", help="مفتاح API اختياري لحماية نقاط النهاية بـ X-API-Key")

    # benchmark subcommand
    subparsers.add_parser("benchmark", help="تشغيل القياس الأكاديمي لحساب Precision / Recall / F1-Score")

    # init subcommand
    init_p = subparsers.add_parser("init", help="تهيئة مشروع محلي بملف .amamn.yml وقالب CI/CD اختيارياً")
    init_p.add_argument("--path", default=".", help="مسار مجلد المشروع")
    init_p.add_argument("--with-ci", action="store_true", help="نسخ قالب CI/CD للمشروع")
    init_p.add_argument(
        "--ci-provider",
        choices=["github", "gitlab", "bitbucket"],
        default="github",
        help="مزوّد CI/CD للقالب (github | gitlab | bitbucket)",
    )

    # explain & diff subcommands
    exp_p = subparsers.add_parser("explain", help="شرح أي فحص أمني (Check ID) بالعربية/الإنجليزية مع مثال كود قبل/بعد")
    exp_p.add_argument("check_id", nargs="?", help="معرّف الفحص (أو اتركه فارغاً لعرض القائمة)")
    exp_p.add_argument("--lang", choices=["ar", "en"], default="ar")
    exp_p.add_argument("--format", choices=["text", "json"], default="text")

    diff_p = subparsers.add_parser("diff", help="مقارنة تقريري JSON بين إصدارين لإظهار الثغرات الجديدة والمُصلَحة")
    diff_p.add_argument("old_report", help="مسار تقرير JSON السابق")
    diff_p.add_argument("new_report", help="مسار تقرير JSON الجديد")

    # doctor subcommand
    doc_p = subparsers.add_parser("doctor", help="فحص جاهزية البيئة والاتصال بـ OSV وقاعدة SQLite ودقة Benchmark")
    doc_p.add_argument("--offline", action="store_true", help="تخطي فحص الاتصال بـ OSV.dev")

    # sbom & sbom-diff subcommands
    sbom_p = subparsers.add_parser("sbom", help="توليد قائمة مكونات البرمجيات القياسية CycloneDX 1.5 SBOM")
    sbom_p.add_argument("--path", default=".", help="مسار مجلد المشروع")
    sbom_p.add_argument("--out", help="مسار حفظ ملف SBOM (مثل sbom.cdx.json)")

    sdiff_p = subparsers.add_parser("sbom-diff", help="مقارنة ملفي CycloneDX SBOM بين إصدارين (Added/Removed/Changed)")
    sdiff_p.add_argument("old_sbom", help="مسار ملف SBOM للإصدار السابق")
    sdiff_p.add_argument("new_sbom", help="مسار ملف SBOM للإصدار الجديد")

    saudit_p = subparsers.add_parser("sbom-audit", help="فحص ملف CycloneDX SBOM سابق مقابل OSV.dev لاكتشاف CVEs الجديدة")
    saudit_p.add_argument("sbom_file", help="مسار ملف SBOM (مثل sbom.cdx.json)")
    saudit_p.add_argument("--offline", action="store_true")
    saudit_p.add_argument("--fail-on", choices=["Critical", "High", "Medium", "Low"])

    # monitor subcommand (Post-Deploy Passive Monitor)
    mon_p = subparsers.add_parser("monitor", help="مراقبة دفاعية سلبية بعد النشر (HTTP/TLS/CSP/CORS) ضمن allowlist صريح")
    mon_p.add_argument("--url", action="append", required=True, help="رابط للمراقبة (يمكن تكراره)")
    mon_p.add_argument("--allowlist", required=True, help="قائمة النطاقات المصرح بمراقبتها مفصولة بفاصلة")
    mon_p.add_argument("--detect-drift", action="store_true", help="اكتشاف الانحراف (Drift) مقارنة بآخر لقطة ومنع تكرار التنبيهات")
    mon_p.add_argument("--release-version", default="", help="ربط لقطة المراقبة برقم الإصدار")
    mon_p.add_argument("--db-path", help="مسار مخصص لقاعدة بيانات SQLite")
    mon_p.add_argument("--webhook-url", help="رابط Slack/Discord/Webhook لإرسال ملخص المراقبة (metadata فقط)")
    mon_p.add_argument("--fail-on", choices=["Critical", "High", "Medium", "Low"])

    # Phase 2 commands: attest, verify-artifact, triage, rule-pack
    att_p = subparsers.add_parser("attest", help="توليد شهادة Provenance/Attestation بـ SHA-256 لملفات البناء")
    att_p.add_argument("artifacts", nargs="+", help="مسار ملف/ملفات البناء")
    att_p.add_argument("--out", required=True, help="مسار حفظ ملف الـ Attestation JSON")
    att_p.add_argument("--release", default="unversioned", help="رقم الإصدار")

    va_p = subparsers.add_parser("verify-artifact", help="التحقق من تكامل وتوقيع ملفات البناء مقابل Attestation")
    va_p.add_argument("attestation_file", help="مسار ملف الـ Attestation JSON")

    tr_p = subparsers.add_parser("triage", help="إدارة فرز الملاحظات (تعيين مالك، حالة، وSLA)")
    tr_p.add_argument("--list", action="store_true", dest="list_all", help="عرض جميع سجلات الفرز وSLA")
    tr_p.add_argument("--project", default="", help="اسم المشروع")
    tr_p.add_argument("--fingerprint", help="بصمة الملاحظة (16 محرفاً)")
    tr_p.add_argument("--owner", default="", help="المالك المسؤول")
    tr_p.add_argument("--status", choices=["open", "in_progress", "resolved", "waived"], default="open")
    tr_p.add_argument("--sla-due", default="", help="تاريخ استحقاق SLA (YYYY-MM-DD)")
    tr_p.add_argument("--note", default="")
    tr_p.add_argument("--db-path", help="مسار مخصص لقاعدة بيانات SQLite")

    rp_p = subparsers.add_parser("rule-pack", help="التحقق من أو تثبيت حزم القواعد الموقّعة والمؤرشفة")
    rp_p.add_argument("action", choices=["verify", "install"])
    rp_p.add_argument("pack_file", help="مسار ملف حزمة القواعد JSON")
    rp_p.add_argument("--path", default=".", help="مسار المشروع عند التثبيت")

    # install-hook & pre-commit subcommands
    hook_p = subparsers.add_parser("install-hook", help="تثبيت حارس Git Pre-Commit Hook لفحص الملفات المجهّزة تلقائياً")
    hook_p.add_argument("--path", default=".", help="مسار مستودع Git المحلي")

    pc_p = subparsers.add_parser("pre-commit", help="فحص الملفات المجهّزة في Git (Staged Files) قبل الـ Commit")
    pc_p.add_argument("--path", default=".", help="مسار مستودع Git المحلي")

    # Phase 1 governance commands: scanners, verify-bundle, release-approve, audit-log
    subparsers.add_parser("scanners", help="عرض سجل الكواشف المسجّلة في ScannerRegistry")

    vb_p = subparsers.add_parser("verify-bundle", help="التحقق من تكامل Release Evidence Bundle (SHA-256)")
    vb_p.add_argument("bundle_file", help="مسار ملف حزمة الأدلة")

    ra_p = subparsers.add_parser("release-approve", help="تسجيل موافقة بشرية موثقة لإصدار في Audit Log")
    ra_p.add_argument("--project", required=True, help="اسم المشروع")
    ra_p.add_argument("--release", required=True, help="رقم الإصدار (مثل v1.4.0)")
    ra_p.add_argument("--by", required=True, help="اسم المُعتمد")
    ra_p.add_argument("--decision", choices=["APPROVED", "REJECTED"], default="APPROVED")
    ra_p.add_argument("--note", default="")
    ra_p.add_argument("--db-path", help="مسار مخصص لقاعدة بيانات SQLite")

    al_p = subparsers.add_parser("audit-log", help="عرض سجل التدقيق المحلي (Audit Log)")
    al_p.add_argument("--limit", type=int, default=30)
    al_p.add_argument("--db-path", help="مسار مخصص لقاعدة بيانات SQLite")

    ph_p = subparsers.add_parser("prune-history", help="تطبيق سياسة الاحتفاظ والحذف الآمن (secure_delete + VACUUM) لقاعدة SQLite")
    ph_p.add_argument("--days", type=int, default=90, help="الاحتفاظ بسجلات آخر N يوماً فقط")
    ph_p.add_argument("--db-path", help="مسار مخصص لقاعدة بيانات SQLite")

    tm_p = subparsers.add_parser("threat-model", help="توليد نموذج تهديدات STRIDE مبسّط مرتبط بنتائج الفحص")
    tm_p.add_argument("--path", required=True, help="مسار مجلد المشروع المحلي")
    tm_p.add_argument("--offline", action="store_true")

    return parser


def main(argv=None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "benchmark":
        print(json.dumps(run_benchmark(), ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "init":
        print(
            json.dumps(
                init_project(args.path, with_ci=args.with_ci, ci_provider=args.ci_provider),
                ensure_ascii=False,
                indent=2,
            )
        )
        sys.exit(0)

    if args.command == "explain":
        if not args.check_id:
            print(json.dumps(sorted(EXPLAIN_CATALOG.keys()), ensure_ascii=False, indent=2))
            sys.exit(0)
        info = explain_check(args.check_id, lang=args.lang)
        if not info:
            print(f"لم يتم العثور على شرح للمعرّف '{args.check_id}'. استخدم 'explain' بدون معاملات لعرض القائمة.", file=sys.stderr)
            sys.exit(1)
        if args.format == "json":
            print(json.dumps(info, ensure_ascii=False, indent=2))
        else:
            print(format_explain_text(info, lang=args.lang))
        sys.exit(0)

    if args.command == "diff":
        print(json.dumps(diff_scan_reports(args.old_report, args.new_report), ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "scanners":
        print(json.dumps(DEFAULT_REGISTRY.list_specs(), ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "verify-bundle":
        res = verify_release_evidence_bundle(args.bundle_file)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if res["valid"] else 2)

    if args.command == "release-approve":
        store = HistoryStore(db_path=args.db_path)
        rec = store.save_release_approval(args.project, args.release, args.by, args.decision, args.note)
        print(json.dumps(rec, ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "audit-log":
        store = HistoryStore(db_path=args.db_path)
        print(json.dumps(store.list_audit_log(limit=args.limit), ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "prune-history":
        store = HistoryStore(db_path=args.db_path)
        print(json.dumps(store.prune_old_records(retention_days=args.days), ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "threat-model":
        res = run_coordinator_scan(
            ScanRequest(project_path=args.path, offline=args.offline, skip_git=True)
        )
        print(json.dumps(generate_threat_model(args.path, res.findings), ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "doctor":
        res = run_doctor(check_network=not args.offline)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if res["overall_healthy"] else 1)

    if args.command == "sbom":
        if args.out:
            sbom = export_sbom(args.path, args.out)
            print(f"تم توليد ملف CycloneDX 1.5 SBOM ({len(sbom['components'])} مكتبة) في: {args.out}")
        else:
            print(json.dumps(generate_cyclonedx_sbom(args.path), ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "sbom-diff":
        print(json.dumps(diff_sboms(args.old_sbom, args.new_sbom), ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "sbom-audit":
        f_list = audit_sbom_file(args.sbom_file, offline=args.offline)
        summary = build_summary(None, args.sbom_file, f_list)
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        if exceeds_fail_threshold(f_list, args.fail_on):
            sys.exit(2)
        sys.exit(0)

    if args.command == "monitor":
        allow = {h.strip() for h in args.allowlist.split(",") if h.strip()}
        try:
            summary = run_passive_monitor(
                args.url,
                allow,
                db_path=args.db_path,
                release_version=args.release_version,
                detect_drift=args.detect_drift,
            )
        except Exception as exc:
            print(f"خطأ: {exc}", file=sys.stderr)
            sys.exit(1)
        if args.webhook_url and (not args.detect_drift or summary.get("should_alert", True)):
            send_webhook_notification(args.webhook_url, summary, project_name="Post-Deploy Monitor")
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        if args.fail_on:
            from .models import Finding as _F
            f_objs = [_F(**f) for f in summary["findings"]]
            if exceeds_fail_threshold(f_objs, args.fail_on):
                sys.exit(2)
        sys.exit(0)

    if args.command == "attest":
        doc = create_artifact_attestation(args.artifacts, args.out, release_version=args.release)
        print(json.dumps(doc, ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "verify-artifact":
        res = verify_artifact_attestation(args.attestation_file)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if res["valid"] else 2)

    if args.command == "triage":
        store = HistoryStore(db_path=args.db_path)
        if args.list_all or not args.fingerprint:
            print(json.dumps(store.list_triage(args.project or None), ensure_ascii=False, indent=2))
        else:
            rec = store.upsert_triage(
                fingerprint=args.fingerprint,
                project_label=args.project or "default",
                owner=args.owner,
                status=args.status,
                sla_due=args.sla_due,
                note=args.note,
            )
            print(json.dumps(rec, ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "rule-pack":
        if args.action == "verify":
            res = verify_rule_pack(args.pack_file)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            sys.exit(0 if res["valid"] else 2)
        res = install_rule_pack(args.pack_file, args.path)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "install-hook":
        hp = install_precommit_hook(args.path)
        print(f"تم تثبيت حارس Pre-Commit بنجاح في: {hp}")
        sys.exit(0)

    if args.command == "pre-commit":
        staged_findings = scan_staged_files(args.path)
        if not staged_findings:
            print("Seven Tech Amamn Pre-Commit: OK (لا توجد أسرار أو ثغرات عالية في الملفات المجهّزة).")
            sys.exit(0)
        print(f"Seven Tech Amamn Pre-Commit: تم منع الـ Commit لوجود {len(staged_findings)} ملاحظة حرجة/عالية:", file=sys.stderr)
        for f in staged_findings:
            loc = f"{f.location}:{f.line}" if f.line else (f.location or "-")
            print(f"  - [{f.severity}] ({f.check}) {loc}: {f.message}", file=sys.stderr)
        sys.exit(2)

    if args.command == "ui":
        run_web_ui(port=args.port, db_path=args.db_path, api_key=args.api_key)
        sys.exit(0)

    if args.command == "portfolio":
        store = HistoryStore(db_path=args.db_path)
        print(json.dumps(store.get_portfolio(), ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "history":
        store = HistoryStore(db_path=args.db_path)
        print(json.dumps(store.list_recent(limit=args.limit), ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "matrix":
        print(json.dumps(extract_access_matrix(args.path), ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "gen-tests":
        code = generate_laravel_security_tests(args.path)
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(code, encoding="utf-8")
            print(f"تم توليد ملف اختبارات الأمان في: {out_p}")
        else:
            print(code)
        sys.exit(0)

    if args.command == "asvs":
        findings = run_all_scanners(project_path=args.path, offline=args.offline, profile=args.profile)
        print(json.dumps(evaluate_asvs_checklist(findings, project_path=args.path), ensure_ascii=False, indent=2))
        sys.exit(0)

    if args.command == "fix":
        findings = run_all_scanners(project_path=args.path, offline=True, skip_git=True)
        proposals = generate_autofix_proposals(args.path, findings)
        if not proposals:
            print("لا توجد إصلاحات تلقائية مقترحة حالياً.")
            sys.exit(0)
        for p in proposals:
            print(f"\n=== [{p.rule}] {p.description} ===")
            print(p.diff)
        if args.apply:
            count = apply_proposals(proposals, project_path=args.path, backup=args.backup)
            print(f"\nتم تطبيق {count} إصلاحات آمنة بنجاح.")
        else:
            print("\n(وضع المعاينة فقط — أضف --apply لتطبيق هذه التعديلات فعلياً).")
        sys.exit(0)

    if args.command == "scan":
        if not args.path and not args.url:
            print("يجب تحديد --path أو --url أو كليهما.", file=sys.stderr)
            sys.exit(1)

        label_for_gate = Path(args.path).name if args.path else (args.url or "local-project")
        release_approval_for_gate = (
            HistoryStore(db_path=args.db_path).get_release_approval(label_for_gate, args.release_version)
            if (args.policy_path or args.preset or args.evidence_out) and args.release_version != "unversioned"
            else None
        )
        try:
            scan_res = run_coordinator_scan(
                ScanRequest(
                    project_path=args.path,
                    target_url=args.url,
                    profile=args.profile,
                    offline=args.offline,
                    skip_git=args.skip_git,
                    strict_sca=args.strict_sca,
                    strict=args.strict,
                    changed_ref=args.changed_ref,
                    jobs=args.jobs,
                    use_cache=not args.no_cache,
                    suppressions_path=args.suppressions,
                    preset=args.preset,
                    policy_path=args.policy_path,
                    vex_path=args.vex,
                    timeout_seconds=args.timeout_seconds,
                    release_approval=release_approval_for_gate,
                )
            )
            findings = scan_res.findings
            telemetry = scan_res.telemetry
        except Exception as exc:
            print(f"خطأ: {exc}", file=sys.stderr)
            sys.exit(1)

        persistence_blocked = scan_res.is_partial
        if args.save_baseline and not persistence_blocked:
            save_baseline(findings, args.save_baseline)
        elif args.save_baseline:
            print(
                "لم يُحفظ خط الأساس: نتيجة الفحص جزئية ولا تصلح كمرجع كامل للمشروع.",
                file=sys.stderr,
            )

        suppressed = scan_res.suppressed_count
        if args.baseline:
            findings, base_sup = filter_against_baseline(findings, args.baseline)
            suppressed += base_sup

        summary = build_summary(
            args.url,
            args.path,
            findings,
            suppressed,
            scanner_telemetry=[t.to_telemetry_dict() for t in telemetry],
            scan_scope=scan_res.scope,
            is_partial=scan_res.is_partial,
            base_ref=scan_res.base_ref,
        )
        summary["metrics"] = scan_res.metrics
        summary["coverage_matrix"] = scan_res.coverage_matrix
        summary["gate_decision"] = scan_res.gate_decision

        if args.record_history and not persistence_blocked:
            HistoryStore(db_path=args.db_path).record_scan(summary)
        elif args.record_history:
            print(
                "لم يُسجّل الفحص في التاريخ: النتيجة جزئية ولا تصلح لمقارنة الاتجاهات.",
                file=sys.stderr,
            )

        if args.json_out:
            Path(args.json_out).write_text(
                json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        if args.html_out:
            asvs_data = None
            if args.include_asvs:
                if persistence_blocked:
                    print(
                        "تم تخطي قائمة ASVS لأن الفحص الجزئي لا يصلح لإثبات الامتثال.",
                        file=sys.stderr,
                    )
                else:
                    asvs_data = evaluate_asvs_checklist(findings, lang=args.lang, project_path=args.path)
                    label = Path(args.path).name if args.path else (args.url or "local-project")
                    signoffs = HistoryStore(db_path=args.db_path).get_asvs_signoffs(label)
                    for it in asvs_data["items"]:
                        if it["id"] in signoffs:
                            it["signed_by"] = signoffs[it["id"]]["signed_by"]
            export_html(
                summary,
                args.html_out,
                company_name=args.company,
                lang=args.lang,
                logo_url=args.logo_url,
                project_name=args.project_name,
                asvs=asvs_data,
            )
        if args.sarif_out:
            export_sarif(
                findings,
                args.sarif_out,
                scan_scope=scan_res.scope,
                is_partial=scan_res.is_partial,
                base_ref=scan_res.base_ref,
            )
        if args.pr_comment_out:
            export_pr_comment(summary, args.pr_comment_out)
        if args.badge_out:
            export_svg_badge(summary, args.badge_out)
        if args.evidence_out:
            label = Path(args.path).name if args.path else (args.url or "local-project")
            store = HistoryStore(db_path=args.db_path)
            approval = store.get_release_approval(label, args.release_version)
            sbom_doc = generate_cyclonedx_sbom(args.path) if args.path else None
            asvs_doc = (
                evaluate_asvs_checklist(findings, lang=args.lang, project_path=args.path)
                if not persistence_blocked
                else None
            )
            att_doc = (
                json.loads(Path(args.attestation).read_text(encoding="utf-8"))
                if args.attestation
                else None
            )
            create_release_evidence_bundle(
                summary=summary,
                gate_decision=scan_res.gate_decision,
                coverage_matrix=scan_res.coverage_matrix,
                output_path=args.evidence_out,
                release_version=args.release_version,
                sbom=sbom_doc,
                asvs=asvs_doc,
                release_approval=approval,
                vex_applied=scan_res.vex_applied,
                artifact_attestation=att_doc,
            )
        if args.webhook_url:
            send_webhook_notification(args.webhook_url, summary, project_name=args.project_name)

        if args.format == "json":
            print(json.dumps(summary, ensure_ascii=False, indent=2))
        else:
            print(format_console_summary(summary, lang=args.lang))

        if scan_res.strict_failed or exceeds_fail_threshold(findings, args.fail_on):
            sys.exit(2)
        if persistence_blocked and (args.save_baseline or args.record_history):
            sys.exit(1)


if __name__ == "__main__":
    main()

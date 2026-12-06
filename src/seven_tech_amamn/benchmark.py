import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

from .context import ScanContext
from .scanners.api_mobile_go_auditor import audit_api_mobile_go_context
from .scanners.cloud_supply_auditor import audit_cloud_and_supply_chain_context
from .scanners.php_taint import scan_php_taint_content
from .scanners.sast_scanner import scan_source_content


@dataclass
class BenchmarkCase:
    name: str
    filename: str
    code: str
    expected_vulnerable: bool
    language: str
    rule_group: str


BENCHMARK_SUITE: List[BenchmarkCase] = [
    # --- PHP True Positives ---
    BenchmarkCase("php_sqli_concat", "vuln_sql.php", '<?php $r = mysqli_query($c, "SELECT * FROM users WHERE id=" . $_GET["id"]);', True, "php", "sqli"),
    BenchmarkCase("php_xss_echo", "vuln_xss.php", '<?php echo $_POST["comment"];', True, "php", "xss"),
    BenchmarkCase("php_unserialize", "vuln_obj.php", '<?php $obj = unserialize($payload);', True, "php", "deserialization"),
    BenchmarkCase("php_hardcoded_secret", "vuln_secret.php", '<?php $api_key = "LiveSecretTokenValue123456";', True, "php", "secrets"),
    BenchmarkCase("php_taint_multiline_sql", "vuln_taint.php", '<?php\nfunction search($request) {\n    $q = $request->input("q");\n    $term = $q;\n    return DB::table("items")->whereRaw("name = " . $term)->get();\n}\n', True, "php", "taint-sqli"),
    BenchmarkCase("php_taint_multiline_file", "vuln_taint_file.php", '<?php\nfunction readDoc($request) {\n    $path = $request->input("file");\n    return file_get_contents($path);\n}\n', True, "php", "taint-path"),
    # --- Python True Positives ---
    BenchmarkCase("py_ast_eval", "vuln_eval.py", 'def run(x):\n    return eval(x)\n', True, "python", "code-exec"),
    BenchmarkCase("py_ast_shell_true", "vuln_cmd.py", 'import subprocess\nsubprocess.run("ls -la", shell=True)\n', True, "python", "cmd-inj"),
    BenchmarkCase("py_ast_tls_disabled", "vuln_tls.py", 'import requests\nrequests.get("https://example.local", verify=False)\n', True, "python", "tls"),
    BenchmarkCase("py_ast_taint_sqli", "vuln_taint_sql.py", 'def get_user(request, cursor):\n    uid = request.args.get("id")\n    q = f"SELECT * FROM users WHERE id = {uid}"\n    cursor.execute(q)\n', True, "python", "taint-sqli"),
    BenchmarkCase("py_ast_taint_open", "vuln_taint_open.py", 'def read_file(request):\n    fn = request.form["name"]\n    return open(fn).read()\n', True, "python", "taint-path"),
    # --- JS/TS True Positives ---
    BenchmarkCase("js_innerhtml", "vuln_dom.js", 'el.innerHTML = userInput;', True, "javascript", "xss"),
    BenchmarkCase("js_jwt_alg_none", "vuln_jwt.js", 'const jwt = require("jsonwebtoken");\njwt.verify(tok, sec, { algorithms: ["HS256", "none"] });\n', True, "javascript", "jwt"),  # auditor-ignore
    BenchmarkCase("react_dangerously_html", "vuln_react.tsx", 'export const C = ({h}: any) => <div dangerouslySetInnerHTML={{__html: h}} />;\n', True, "typescript", "xss"),
    # --- Go True Positives ---
    BenchmarkCase("go_tls_skip_verify", "vuln_tls.go", 'package main\nimport "crypto/tls"\nvar c = &tls.Config{InsecureSkipVerify: true}\n', True, "go", "tls"),
    BenchmarkCase("go_sql_concat", "vuln_sql.go", 'package main\nfunc f(db any, id string) { db.Query("SELECT * FROM u WHERE id=" + id) }\n', True, "go", "sqli"),
    # --- Cloud / IaC True Positives ---
    BenchmarkCase("firebase_open_write", "firestore.rules", 'service cloud.firestore { match /x/{id} { allow read, write: if true; } }\n', True, "cloud", "access-control"),
    BenchmarkCase("nginx_weak_tls", "nginx.conf", 'http { ssl_protocols TLSv1.1 TLSv1.2; }\n', True, "cloud", "tls"),
    # --- PHP True Negatives ---
    BenchmarkCase("php_safe_prepared_stmt", "safe_sql.php", '<?php $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?"); $stmt->execute([$id]);', False, "php", "sqli"),
    BenchmarkCase("php_safe_escaped_echo", "safe_xss.php", '<?php echo htmlspecialchars($name, ENT_QUOTES, "UTF-8");', False, "php", "xss"),
    BenchmarkCase("php_safe_system_word", "safe_system_word.php", '<?php $role = "system"; $setting = SystemSetting::get("system_name");', False, "php", "cmd-inj"),
    BenchmarkCase("php_suppressed_inline", "safe_suppressed.php", '<?php $h = md5($val); // auditor-ignore: weak-hash-algorithm', False, "php", "crypto"),
    BenchmarkCase("php_cache_key_md5_info_only", "safe_cache.php", '<?php $cache_key = md5($slug);', False, "php", "crypto"),
    BenchmarkCase("php_taint_safe_intval", "safe_taint_int.php", '<?php\nfunction getById($request) {\n    $id = intval($request->input("id"));\n    return DB::table("items")->whereRaw("id = " . $id)->get();\n}\n', False, "php", "taint-sqli"),
    BenchmarkCase("php_taint_safe_bindings", "safe_taint_bind.php", '<?php\nfunction searchSafe($request) {\n    $q = $request->input("q");\n    return DB::table("items")->whereRaw("name = ?", [$q])->get();\n}\n', False, "php", "taint-sqli"),
    BenchmarkCase("php_safe_db_raw_column_with_where_param", "safe_db_raw_col.php", '<?php $q->where(DB::raw("REPLACE(name, \'أ\', \'ا\')"), \'like\', \'%\' . $part . \'%\');', False, "php", "sqli"),
    BenchmarkCase("php_safe_static_shell_exec", "safe_static_cmd.php", '<?php $php = trim((string) @shell_exec(\'command -v php 2>/dev/null\'));', False, "php", "cmd-inj"),
    BenchmarkCase("php_safe_int_cast_shell_exec", "safe_int_cmd.php", '<?php\n$pid = (int) ($runner["pid"] ?? 0);\n$out = shell_exec("ps -p " . $pid . " -o pid=");', False, "php", "cmd-inj"),
    # --- Python True Negatives ---
    BenchmarkCase("py_ast_eval_in_comment_and_string", "safe_py.py", '# eval(x) in comment\nmsg = "do not call eval(x)"\n', False, "python", "code-exec"),
    BenchmarkCase("py_ast_safe_subprocess", "safe_cmd.py", 'import subprocess\nsubprocess.run(["ls", "-la"], shell=False)\n', False, "python", "cmd-inj"),
    BenchmarkCase("py_ast_taint_safe_param", "safe_taint_sql.py", 'def get_user(request, cursor):\n    uid = request.args.get("id")\n    cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))\n', False, "python", "taint-sqli"),
    # --- JS/TS/Go/Cloud True Negatives ---
    BenchmarkCase("js_safe_textcontent", "safe_dom.js", 'el.textContent = userInput;', False, "javascript", "xss"),
    BenchmarkCase("react_safe_dompurify", "safe_react.tsx", 'export const C = ({h}: any) => <div dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(h)}} />;\n', False, "typescript", "xss"),
    BenchmarkCase("go_safe_tls_12", "safe_tls.go", 'package main\nimport "crypto/tls"\nvar c = &tls.Config{MinVersion: tls.VersionTLS12}\n', False, "go", "tls"),
    BenchmarkCase("firebase_safe_auth", "safe_firestore.rules", 'service cloud.firestore { match /x/{id} { allow read, write: if request.auth != null; } }\n', False, "cloud", "access-control"),
]


def _metrics_from_counts(c: Dict[str, int]) -> Dict[str, Any]:
    tp, fp, tn, fn = c["TP"], c["FP"], c["TN"], c["FN"]
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
    }


def _eval_case(case: BenchmarkCase) -> bool:
    findings = scan_source_content(case.code, case.filename)
    if case.filename.endswith(".php"):
        findings.extend(scan_php_taint_content(case.code, case.filename))
    if case.language in ("go", "typescript", "javascript", "cloud"):
        with tempfile.TemporaryDirectory() as tmpdir:
            fpath = Path(tmpdir) / case.filename
            fpath.write_text(case.code, encoding="utf-8")
            ctx = ScanContext(tmpdir)
            if case.language == "cloud":
                findings.extend(audit_cloud_and_supply_chain_context(ctx))
            else:
                findings.extend(audit_api_mobile_go_context(ctx))
    return any(f.severity in ("Critical", "High", "Medium") for f in findings)


def run_benchmark() -> Dict[str, Any]:
    totals = {"TP": 0, "FP": 0, "TN": 0, "FN": 0}
    by_lang: Dict[str, Dict[str, int]] = {}
    by_rule: Dict[str, Dict[str, int]] = {}
    details: List[Dict[str, Any]] = []

    for case in BENCHMARK_SUITE:
        flagged = _eval_case(case)
        if case.expected_vulnerable and flagged:
            outcome = "TP"
        elif not case.expected_vulnerable and flagged:
            outcome = "FP"
        elif not case.expected_vulnerable and not flagged:
            outcome = "TN"
        else:
            outcome = "FN"

        totals[outcome] += 1
        lang_bucket = by_lang.setdefault(case.language, {"TP": 0, "FP": 0, "TN": 0, "FN": 0})
        lang_bucket[outcome] += 1
        rule_bucket = by_rule.setdefault(case.rule_group, {"TP": 0, "FP": 0, "TN": 0, "FN": 0})
        rule_bucket[outcome] += 1

        details.append(
            {
                "case": case.name,
                "language": case.language,
                "rule_group": case.rule_group,
                "expected_vulnerable": case.expected_vulnerable,
                "flagged": flagged,
                "outcome": outcome,
            }
        )

    agg = _metrics_from_counts(totals)
    return {
        "total_cases": len(BENCHMARK_SUITE),
        **agg,
        "by_language": {k: _metrics_from_counts(v) for k, v in sorted(by_lang.items())},
        "by_rule": {k: _metrics_from_counts(v) for k, v in sorted(by_rule.items())},
        "details": details,
    }

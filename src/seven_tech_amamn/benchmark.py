from dataclasses import dataclass
from typing import Any, Dict, List

from .scanners.php_taint import scan_php_taint_content
from .scanners.sast_scanner import scan_source_content


@dataclass
class BenchmarkCase:
    name: str
    filename: str
    code: str
    expected_vulnerable: bool


BENCHMARK_SUITE: List[BenchmarkCase] = [
    # --- True Positives (Should detect >= 1 Medium/High/Critical finding) ---
    BenchmarkCase(
        "php_sqli_concat",
        "vuln_sql.php",
        '<?php $r = mysqli_query($c, "SELECT * FROM users WHERE id=" . $_GET["id"]);',
        True,
    ),
    BenchmarkCase(
        "php_xss_echo",
        "vuln_xss.php",
        '<?php echo $_POST["comment"];',
        True,
    ),
    BenchmarkCase(
        "php_unserialize",
        "vuln_obj.php",
        '<?php $obj = unserialize($payload);',
        True,
    ),
    BenchmarkCase(
        "php_hardcoded_secret",
        "vuln_secret.php",
        '<?php $api_key = "LiveSecretTokenValue123456";',
        True,
    ),
    BenchmarkCase(
        "py_ast_eval",
        "vuln_eval.py",
        'def run(x):\n    return eval(x)\n',
        True,
    ),
    BenchmarkCase(
        "py_ast_shell_true",
        "vuln_cmd.py",
        'import subprocess\nsubprocess.run("ls -la", shell=True)\n',
        True,
    ),
    BenchmarkCase(
        "py_ast_tls_disabled",
        "vuln_tls.py",
        'import requests\nrequests.get("https://example.local", verify=False)\n',
        True,
    ),
    BenchmarkCase(
        "js_innerhtml",
        "vuln_dom.js",
        'el.innerHTML = userInput;',
        True,
    ),
    BenchmarkCase(
        "php_taint_multiline_sql",
        "vuln_taint.php",
        '<?php\nfunction search($request) {\n    $q = $request->input("q");\n    $term = $q;\n    return DB::table("items")->whereRaw("name = " . $term)->get();\n}\n',
        True,
    ),
    BenchmarkCase(
        "php_taint_multiline_file",
        "vuln_taint_file.php",
        '<?php\nfunction readDoc($request) {\n    $path = $request->input("file");\n    return file_get_contents($path);\n}\n',
        True,
    ),
    # --- True Negatives (Safe code — should NOT flag Medium/High/Critical) ---
    BenchmarkCase(
        "php_safe_prepared_stmt",
        "safe_sql.php",
        '<?php $stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?"); $stmt->execute([$id]);',
        False,
    ),
    BenchmarkCase(
        "php_safe_escaped_echo",
        "safe_xss.php",
        '<?php echo htmlspecialchars($name, ENT_QUOTES, "UTF-8");',
        False,
    ),
    BenchmarkCase(
        "php_safe_system_word",
        "safe_system_word.php",
        '<?php $role = "system"; $setting = SystemSetting::get("system_name");',
        False,
    ),
    BenchmarkCase(
        "php_suppressed_inline",
        "safe_suppressed.php",
        '<?php $h = md5($val); // auditor-ignore: weak-hash-algorithm',
        False,
    ),
    BenchmarkCase(
        "php_cache_key_md5_info_only",
        "safe_cache.php",
        '<?php $cache_key = md5($slug);',
        False,
    ),
    BenchmarkCase(
        "py_ast_eval_in_comment_and_string",
        "safe_py.py",
        '# eval(x) in comment\nmsg = "do not call eval(x)"\n',
        False,
    ),
    BenchmarkCase(
        "py_ast_safe_subprocess",
        "safe_cmd.py",
        'import subprocess\nsubprocess.run(["ls", "-la"], shell=False)\n',
        False,
    ),
    BenchmarkCase(
        "js_safe_textcontent",
        "safe_dom.js",
        'el.textContent = userInput;',
        False,
    ),
    BenchmarkCase(
        "php_taint_safe_intval",
        "safe_taint_int.php",
        '<?php\nfunction getById($request) {\n    $id = intval($request->input("id"));\n    return DB::table("items")->whereRaw("id = " . $id)->get();\n}\n',
        False,
    ),
    BenchmarkCase(
        "php_taint_safe_bindings",
        "safe_taint_bind.php",
        '<?php\nfunction searchSafe($request) {\n    $q = $request->input("q");\n    return DB::table("items")->whereRaw("name = ?", [$q])->get();\n}\n',
        False,
    ),
    BenchmarkCase(
        "php_safe_db_raw_column_with_where_param",
        "safe_db_raw_col.php",
        '<?php $q->where(DB::raw("REPLACE(name, \'أ\', \'ا\')"), \'like\', \'%\' . $part . \'%\');',
        False,
    ),
    BenchmarkCase(
        "php_safe_static_shell_exec",
        "safe_static_cmd.php",
        '<?php $php = trim((string) @shell_exec(\'command -v php 2>/dev/null\'));',
        False,
    ),
    BenchmarkCase(
        "php_safe_int_cast_shell_exec",
        "safe_int_cmd.php",
        '<?php\n$pid = (int) ($runner["pid"] ?? 0);\n$out = shell_exec("ps -p " . $pid . " -o pid=");',
        False,
    ),
]


def run_benchmark() -> Dict[str, Any]:
    tp = fp = tn = fn = 0
    details: List[Dict[str, Any]] = []

    for case in BENCHMARK_SUITE:
        findings = scan_source_content(case.code, case.filename)
        if case.filename.endswith(".php"):
            findings.extend(scan_php_taint_content(case.code, case.filename))
        # Only count Medium/High/Critical as positive vulnerability alerts
        flagged = any(f.severity in {"Critical", "High", "Medium"} for f in findings)

        if case.expected_vulnerable and flagged:
            outcome = "TP"
            tp += 1
        elif not case.expected_vulnerable and flagged:
            outcome = "FP"
            fp += 1
        elif not case.expected_vulnerable and not flagged:
            outcome = "TN"
            tn += 1
        else:
            outcome = "FN"
            fn += 1

        details.append(
            {
                "case": case.name,
                "expected_vulnerable": case.expected_vulnerable,
                "flagged": flagged,
                "outcome": outcome,
            }
        )

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return {
        "total_cases": len(BENCHMARK_SUITE),
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "details": details,
    }

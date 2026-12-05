from typing import List


def mask_comments_and_strings(code: str) -> str:
    """
    Lexical state-machine for PHP/JS/TS that masks comments (//, /* */) and
    quoted string contents with spaces while preserving exact line numbers.
    This eliminates false positives from function names inside comments or docs.
    """
    out: List[str] = []
    n = len(code)
    i = 0
    state = "CODE"  # CODE | LINE_COMMENT | BLOCK_COMMENT | SINGLE_STR | DOUBLE_STR | TEMPLATE_STR

    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""

        if state == "CODE":
            if ch == "/" and nxt == "/":
                state = "LINE_COMMENT"
                out.append("  ")
                i += 2
            elif ch == "/" and nxt == "*":
                state = "BLOCK_COMMENT"
                out.append("  ")
                i += 2
            elif ch == "'":
                state = "SINGLE_STR"
                out.append("'")
                i += 1
            elif ch == '"':
                state = "DOUBLE_STR"
                out.append('"')
                i += 1
            elif ch == "`":
                state = "TEMPLATE_STR"
                out.append("`")
                i += 1
            else:
                out.append(ch)
                i += 1
        elif state == "LINE_COMMENT":
            if ch == "\n":
                state = "CODE"
                out.append("\n")
            else:
                out.append(" ")
            i += 1
        elif state == "BLOCK_COMMENT":
            if ch == "*" and nxt == "/":
                state = "CODE"
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
        elif state in ("SINGLE_STR", "DOUBLE_STR", "TEMPLATE_STR"):
            quote = "'" if state == "SINGLE_STR" else ('"' if state == "DOUBLE_STR" else "`")
            if ch == "\\" and i + 1 < n:
                out.append("\n" if nxt == "\n" else "  ")
                i += 2
            elif ch == quote:
                state = "CODE"
                out.append(quote)
                i += 1
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1

    return "".join(out)

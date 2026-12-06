"""Optional Tree-sitter AST backend detection.

Seven Tech Amamn remains 100% zero-dependency by default using Python stdlib AST
and the built-in structural lexer. When users install the optional extra
`pip install seven-tech-amamn[ast]`, this module detects Tree-sitter grammars
for enhanced PHP/JS structural analysis.
"""

from importlib.util import find_spec
from typing import Dict


def get_ast_backend_info() -> Dict[str, object]:
    ts_core = find_spec("tree_sitter") is not None
    ts_php = ts_core and (find_spec("tree_sitter_php") is not None)
    ts_js = ts_core and (find_spec("tree_sitter_javascript") is not None)
    return {
        "python_ast": True,
        "builtin_structural_lexer": True,
        "tree_sitter_installed": ts_core,
        "tree_sitter_php": ts_php,
        "tree_sitter_javascript": ts_js,
        "mode": "tree-sitter" if (ts_php or ts_js) else "builtin-stdlib",
    }

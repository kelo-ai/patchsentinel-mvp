"""Small helpers for reading Python source: functions by qualified name, imports, calls."""
import ast
import warnings

FUNC = (ast.FunctionDef, ast.AsyncFunctionDef)


def parse(src: str):
    """Return the syntax tree, or None when the file is not valid Python 3."""
    try:
        with warnings.catch_warnings():             # old code is full of "invalid escape" warnings
            warnings.simplefilter("ignore")
            return ast.parse(src)
    except (SyntaxError, ValueError, RecursionError):
        return None


def functions(src: str) -> dict[str, ast.AST]:
    """Every function keyed by qualified name: `view`, `Api.get`, `outer.inner`.

    A name defined twice in the same scope (for example a property getter and
    setter) gets a `#2` suffix so the two definitions stay apart.
    """
    tree = parse(src)
    return functions_in(tree) if tree is not None else {}


def functions_in(tree: ast.AST) -> dict[str, ast.AST]:
    """Same as functions(), for a tree you already hold (so its nodes can be edited)."""
    out: dict[str, ast.AST] = {}

    def walk(node, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, FUNC + (ast.ClassDef,)):
                q = prefix + child.name
                if isinstance(child, FUNC):
                    n, base = 2, q
                    while q in out:
                        q, n = f"{base}#{n}", n + 1
                    out[q] = child
                walk(child, q + ".")
            else:
                walk(child, prefix)

    walk(tree, "")
    return out


def enclosing_function(src: str, line: int) -> str:
    """Qualified name of the innermost function containing `line`, or ''."""
    best, span = "", None
    for name, node in functions(src).items():
        if node.lineno <= line <= node.end_lineno:
            size = node.end_lineno - node.lineno
            if span is None or size < span:
                best, span = name, size
    return best


def import_aliases(src: str) -> dict[str, str]:
    """Map each imported local name to what it really is.

    `import os.path as p`            -> {"p": "os.path"}
    `from shlex import quote as q`   -> {"q": "shlex.quote"}
    """
    tree = parse(src)
    out: dict[str, str] = {}
    if tree is None:
        return out
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    out[a.asname] = a.name
                else:
                    out[a.name.split(".")[0]] = a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                if a.name != "*":
                    out[a.asname or a.name] = f"{node.module}.{a.name}"
    return out


def dotted(node) -> str:
    """`a.b.c` for a Name/Attribute chain, '' for anything else."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return f"{base}.{node.attr}" if base else ""
    return ""


def qualify(name: str, aliases: dict[str, str]) -> str:
    head, _, rest = name.partition(".")
    if head in aliases:
        return aliases[head] + ("." + rest if rest else "")
    return name


def calls(fn: ast.AST, aliases: dict[str, str]) -> dict[str, str]:
    """Calls inside `fn` as {qualified name: name as written in the code}."""
    out = {}
    for n in ast.walk(fn):
        if isinstance(n, ast.Call):
            written = dotted(n.func)
            if written:
                out[qualify(written, aliases)] = written
    return out

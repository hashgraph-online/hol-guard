"""Tell code apart from comments and text for the code quality checks.

Every reader here returns ``None`` when it cannot read a file reliably. The
caller then keeps the plain text check, so a file never gets a weaker answer
because it was hard to read.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
import warnings
from bisect import bisect_left
from typing import NamedTuple

# Text handed to one of these can run, or reach a file or page that runs it.
_PYTHON_TEXT_SINK_RE = re.compile(
    r"exec|spawn|subprocess|[Pp]open|PyRun_\w*|"
    r"\b(?:compile|system|run\w*|timeit|evaluate\w*|write\w*|dump\w*|send\w*|render\w*|redirect_std\w+)\b"
    r"|\b(?:file|stdout|stderr)\s*="
)
# A file that reads its own documentation or source can run what it says.
_READS_OWN_TEXT_RE = re.compile(
    r"__doc__|getdoc|get_docstring|getsource|get_source|doctest|open\(\s*__file__|__file__\)\s*\.read"
)
# A file that finds its own source, reads text and runs text can run its comments.
_FINDS_OWN_SOURCE_RE = re.compile(r"__file__|getsource|get_source")
_READS_TEXT_RE = re.compile(r"read|open|getsource|get_source|getline")
_RUNS_TEXT_RE = re.compile(r"""\bexec\b|(?<!\.)\bcompile\b|builtins\.compile|["']-c["']""")
# The same for a script. ``pattern.exec(text)`` only searches, so a member named
# ``exec`` counts where the file names a module that starts processes.
_SCRIPT_TEXT_SINK_RE = re.compile(
    r"(?<![a-z])eval(?!\w)|(?<![\w$])(?:Async)?(?:Generator)?Function(?![\w$])"
    r"|\.\s*constructor|constructor(?!\s*\()|setTimeout|setInterval|setImmediate|execScript"
    r"|\bvm\b|_compile\b|requireFromString|evaluate\w*"
    r"|(?<![.\w$])exec\w*\s*\(|exec(?:Sync|File\w*|a)\b|spawn|\bfork\b|\bBun\b|\bzx\b|shelljs|\$`"
    r"|Deno\s*\.\s*(?:Command|run)\b|Worker|Blob|createObjectURL|postMessage"
    r"|innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment|srcdoc|setAttribute|dangerouslySet"
    r"|createElement|(?:textContent|innerText|\.\s*text)\s*=(?!=)|createWriteStream|(?:write|append)File"
    r"|(?:globalThis|window|global|self|this)\s*(?:\?\.\s*)?\["
    # These read a member by a name given as text.
    r"|\bReflect\b|getOwnPropertyDescriptor"
    # A module whose name is only known when the script runs.
    r"|\b(?:require|import|getBuiltinModule)\s*\((?!\s*(?:[\"'][^\"'\n]*[\"']|`[^`$]*`)\s*[,)])"
    r"|[{,]\s*\[[^\[\]\n]{1,80}\]\s*:[^{}\n]{0,80}\}\s*=(?![=>])"
    # A member whose name is only known when the script runs.
    r"|[\w$)\]]\s*(?:\?\.\s*)?\[(?!\s*(?:\d+|[\"'`][^\"'`\\]*[\"'`])\s*\])[^\[\]\n]+\]\s*(?:\?\.\s*)?\("
    r"|[\w$)\]]\s*(?:\?\.\s*)?\[[^\[\]\n]*(?:[\"'`]\s*\+|\+\s*[\"'`]|\$\{)"
)
# Each name is read once and whole, so a long one costs no more than its length.
_SCRIPT_NAME_RE = re.compile(
    r"(?<![\w$])(?P<name>[\w$]+)"
    r"(?:(?P<call>(?:[\"'`]\s*\]\s*)?\s*(?:\??\.\s*(?:bind|call|apply)\s*)?(?:\?\.\s*)?\()|(?P<renamed>\s+as\s)|(?=\s*:\s*(?P<alias>[\w$]+)\s*[,}=]))?"
)
_BRACKET_RE = re.compile(r"[()\[\]{}]")
# What follows a closing bracket tells a pattern or a parameter list from a plain value.
_AFTER_A_PATTERN_RE = re.compile(r"\s*(?:(?P<typed>\??\s*:)|=(?![=>])|(?:of|in)\b|(?P<body>=>|\{)|(?P<inner>[,)\]}]))")
_SCRIPT_ADDS_RE = re.compile(r"add|execute|inject|insert")
_SCRIPT_CALLED_SINK_RE = re.compile(r"(?<![a-z])eval|write|append|output|send|render")
# ``stdout.write`` without a call hands the function to another name. ``stats.evalCount``
# is a number, so an evaluation method counts only by what it says it evaluates.
_SCRIPT_HANDED_ON_RE = re.compile(
    r"(?:\.\s*|\[\s*[\"'`])"
    r"(?:write|append|send|eval_?(?:Code|Script|Module|Source|Expression|String|Text|File|J[sS]|Async|Sync)\w*)"
    r"(?![\w$])(?!\s*(?:\?\.\s*)?\()"
)
# A request with a body sends text. Either one alone does not, and ``.fetch(name)``
# only hands a function over.
_SCRIPT_REQUEST_RE = re.compile(
    r"(?<![.\w$])fetch\s*(?:\?\.\s*)?\(|\.\s*fetch\s*(?:\?\.\s*)?\((?!\s*[\w$.]+\s*\))"
    r"|\b[rR]equest\s*(?:\?\.\s*)?\("
)
_SCRIPT_REQUEST_BODY_RE = re.compile(
    r"\bbody(?:\s*[:,}]|[\"'`]\s*(?:\]\s*)?:)"
    r"|(?:\.\s*body|\[\s*[\"'`]body[\"'`]\s*\])\s*(?:\+|\?\?|\|\|)?=(?![=>])"
    # An escaped name can spell ``body``.
    r"|\\[^\"'`\n]{0,40}[\"'`]\s*(?:\]\s*(?:\+|\?\?|\|\|)?=(?![=>])|(?:\]\s*)?:)"
)
_SCRIPT_ADDRESS = r"(?i:javascript:|data:(?!image/(?:png|jpe?g|gif|webp)[;,])(?:[\w.+-]+/|[,;]))"
# These name a sink inside a string: a module, or the scheme of a script address.
_SCRIPT_SINK_NAME_RE = re.compile(
    r"[\"'`](?:node:)?(?:child_process|worker_threads|vm|repl)(?:/promises)?[\"'`]"
    r"|" + _SCRIPT_ADDRESS
)
_SCRIPT_ADDRESS_RE = re.compile(_SCRIPT_ADDRESS)
# Another file can run a value that this one gives away: it exports, or it does more with
# a shared object than read a member of it. A name before a colon is a key, unless a
# question mark comes first. Some members are the global object again.
_SHARED_MEMBER = r"(?!(?:globalThis|window|global|self|top|parent|frames|opener)(?![\w$]))[\w$]+"
_SCRIPT_EXPORT_RE = re.compile(
    r"(?<![\w$.])export\b(?!\s*(?:type|interface|declare)\b)"
    r"|(?<![\w$])exports(?![\w$])(?!\s*:)|(?<![\w$.])module(?![\w$])(?!\s*:)"
    r"|\?\s*(?:exports|module|globalThis|window|global|self|process)\s*:"
    r"|(?<!typeof )(?<![\w$.])(?:globalThis|window|global|self)(?![\w$])(?!\s*:)"
    r"(?!(?:\s*\??\.\s*" + _SHARED_MEMBER + r")+(?![\w$])(?!\s*(?:\??\.|[-+*/%&|^?]{0,3}=(?![=>])|[\[(\]},]|of\b)))"
    r"|(?<!typeof )(?<![\w$.])process(?![\w$])(?!\s*:)"
    r"(?!(?:\s*\??\.\s*[\w$]+)+(?![\w$])(?!\s*(?:\??\.\s*[\w$]|[-+*/%&|^?]{0,3}=(?![=>]))))"
    # These names lead to a shared object however they are looked up.
    r"|\.\s*globalThis(?![\w$])|(?<![\w$])(?:defaultView|contentWindow|mainModule)(?![\w$])"
    r"|\[\s*[\"'`](?:globalThis|window|global|self|top|parent|frames|opener)[\"'`]\s*\]"
    # So can a name put together from pieces.
    r"|\[\s*(?:[\"'][^\"'\n]*[\"']\s*\+|`[^`\n]*\$\{)"
    # An escaped member name can spell any of these.
    r"|\[\s*[\"'`][^\"'`\n]*\\"
)
# A value written to a member can be read wherever that object is, and an object can be
# reached in too many ways to list. Text is blank here, but its marks are not.
_INDEX = r"\[(?=\s*[^\s\]])(?:[^\[\]]|\[[^\[\]]*\])*\]"
_WRITE_MARK = r"\s*(?:\*\*|<<|>>>?|&&|\|\||\?\?|[-+*/%&|^])?=(?![=>])"
_MEMBER_WRITE_RE = re.compile(r"(?<!\bthis)(?<=[\w$)\]}!])\s*(?:\??\.\s*[\w$]+|" + _INDEX + r")" + _WRITE_MARK)
_PATTERN_WRITE_RE = re.compile(
    r"(?:\.\s*[\w$]+|\w\s*" + _INDEX + r")\s*(?:,[^=;(){}\[\]]*)?[\]}]\s*\)?\s*=(?![=>])"
    r"|\bfor\s*(?:await\s*)?\(\s*(?!(?:const|let|var)\b)[\w$]+(?:\s*\.\s*[\w$]+|\s*" + _INDEX + r")+\s*(?:of|in)\b"
)
# ``Object.assign({}, options)`` fills a new object.
_WRITING_CALL_RE = re.compile(
    r"(?<![\w$])(?:assign(?!\s*\(\s*\{\s*\})|definePropert(?:y|ies)|setPrototypeOf|__define[GS]etter__|Reflect)(?![\w$])"
)
# A helper can be imported under any name and write the supplied object onto
# an imported value. Keep property text until cross-module calls are known.
_OBJECT_HELPER_HEAD_RE = re.compile(r"(?<![\w$.])[\w$]+(?:\s*\.\s*[\w$]+)*\s*\(")
_OBJECT_ARGUMENT_RE = re.compile(r",\s*\{")


def _calls_with_object(code: str) -> bool:
    # A semicolon may belong to a comment or a string inside the call. Keep
    # the check conservative and scan each pattern once across the file.
    head = _OBJECT_HELPER_HEAD_RE.search(code)
    return head is not None and _OBJECT_ARGUMENT_RE.search(code, head.end()) is not None


# ``const item: Shapes.Item = `` names a type, and ``const [a, b] = `` makes new names.
_DECLARED_RE = re.compile(
    r"\b(?:const|let|var)\s+[\w$]+\s*:\s*[\w$.\s<>\[\],|\"']*\Z|(?<![\w$.])(?<!\.\s)(?:const|let|var)\Z"
)
# A test may silence the console and put it back. No text is kept by that.
_CONSOLE_WRITE_RE = re.compile(
    r"(?<![\w$.])console\s*\.\s*(?P<method>[\w$]+)\s*=(?![=>])\s*"
    r"(?:\([^()=]*\)\s*=>\s*(?:\{\s*\}|void\b[^|?+;\n]*;)|(?P<saved>[\w$]+)\s*;)"
)
_OWN_CONSOLE_RE = re.compile(r"\b(?:const|let|var|function|class|import)\s+console\b|[{,(:]\s*console\s*[,)}=]")
# Extracted methods can be called with a different receiver, even for a local list.
_INDIRECT_MUTATION_RE = re.compile(
    r"(?:[{,]\s*['\"]?(?:push|unshift|splice|fill|set|add)['\"]?\s*[:,}=]"
    r"|(?:\.\s*|\[\s*['\"])(?:apply|call|bind)(?![\w$]))"
)
# A list or map takes values through its methods. Only one made in this file is its own.
_FILLED_RE = re.compile(
    r"(?:(?<![\w$.\])])(?:this\s*\.\s*(?P<field>[\w$]+)|(?P<owner>[\w$]+))\s*)?!?\s*"
    r"(?:\??\.\s*|\[\s*[\"'`])(?:push|unshift|splice|fill|set|add)(?![\w$])"
)
# A test sets up its environment from a named value. Text written in the call still counts.
_SETS_A_VARIABLE_RE = re.compile(
    r"(?<![\w$.])Deno\.env\.set\(\s*(?:[\w$]+|\"[A-Z][A-Z0-9_]*\"|'[A-Z][A-Z0-9_]*'|\"\s*\"|'\s*')\s*,\s*[\w$]+\s*,?\s*\)"
)
_MADE_HERE = r"\s*(?::[^=;\n]*)?=\s*(?:\[\s*\]\s*(?:;|\n|\Z)|new\s+(?:Map|Set|WeakMap|WeakSet)\b)"
# Outside a class ``this`` can be the exports of the file, or the global object.
_THIS_RE = re.compile(r"(?<![\w$.])this(?![\w$])")
_CLASS_HEAD_RE = re.compile(r"(?<![\w$.])class(?![\w$])[^(){}\[\];]*\Z")
_CLASS_HEAD_LENGTH = 200
# The text of a regular expression can be read back as a string.
_PATTERN_TEXT_RE = re.compile(r"(?:\.\s*|\[\s*[\"'`])source(?![\w$])|[{,]\s*source(?![\w$])[^{}\n]{0,80}\}\s*=(?![=>])")
# ``child_\x70rocess`` is another way to write ``child_process``.
_SCRIPT_ESCAPE_RE = re.compile(
    r"\\(?:u\{0*(?P<point>[0-9a-fA-F]{1,6})\}|u(?P<four>[0-9a-fA-F]{4})|x(?P<two>[0-9a-fA-F]{2})"
    r"|(?P<octal>[0-3]?[0-7]{1,2})|(?P<plain>\r\n|[\s\S]))"
)
_CONTROL_ESCAPES = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
# The address of a script is read without these.
_NOT_IN_AN_ADDRESS_RE = re.compile(r"[\t\n\r]")
# After one of these words a bracket opens a list, not a member name.
_WORDS_BEFORE_A_LIST = frozenset(
    {"return", "default", "case", "in", "typeof", "instanceof", "void", "delete", "throw", "else", "do", "new"}
)
# Where a tag could open. A ``<`` right after another name starts type arguments instead.
_TAG_START_RE = re.compile(
    r"(?<![\w$])<|(?<![\w$.])(?:return|default|case|yield|await|else|do|in|of|typeof|void|delete|throw|new)<"
)
# Text with a space or a round bracket in it does not name a sink.
_NOT_A_NAME_RE = re.compile(r"[\s()]")
# An escape or a ``$`` can still spell one.
_MAY_SPELL_A_NAME_RE = re.compile(r"[\\$]")
# A script cannot start with the header of a unified diff, so such text never runs.
_DIFF_TEXT_RE = re.compile(r"--- (?:a/|/dev/null)[^\\\n]*(?:\\n|\n)\+\+\+ (?:b/|/dev/null)[^\\\n]*(?:\\n|\n)@@")
# Markup and legacy HTML comments follow other rules than script text.
_MARKUP_RE = re.compile(r"</|/>|<!--|--!?>")
_LEGACY_COMMENT_RE = re.compile(r"<!--|--!?>")
_REGEX_AFTER_WORDS = frozenset(
    {"return", "typeof", "instanceof", "in", "case", "do", "else", "void", "delete", "throw"}
)
_UNSURE_WORDS = frozenset({"of", "yield", "await", "async", "as", "default", "extends", "let", "static"})
_CONDITION_WORDS = frozenset({"if", "while", "for", "with"})
_LINE_ENDS = "\n\r\u2028\u2029"
_WORD_RE = re.compile(r"[^\W]+(?:[$#]+[^\W]*)*|[$#]+[^\W]*(?:[$#]+[^\W]*)*")

# ``1.`` is a whole number, so its dot does not lead to a member name.
_NUMBER_RE = re.compile(r"0[xXbBoO]\w+|[0-9][0-9_]*(?:\.[0-9_]*)?(?:[eE][+-]?[0-9][0-9_]*)?n?", re.ASCII)
_CLOSES = {")": frozenset({"(", "condition", "unsure"}), "]": frozenset({"["}), "}": frozenset({"{"})}


_OWN_SCOPES = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.Lambda,
    ast.ListComp,
    ast.SetComp,
    ast.DictComp,
    ast.GeneratorExp,
)


class PythonCalls(NamedTuple):
    direct_eval: bool
    script_constructor: bool


def _docstrings(tree: ast.AST) -> set[int]:
    return {
        id(node.value) for node in ast.walk(tree) if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
    }


def _runs_own_source(content: str) -> bool:
    return all(pattern.search(content) for pattern in (_FINDS_OWN_SOURCE_RE, _READS_TEXT_RE, _RUNS_TEXT_RE))


def _comments(content: str) -> list[str]:
    """The comments of a file, or its whole text where they cannot be told apart."""
    try:
        tokens = tuple(tokenize.generate_tokens(io.StringIO(content).readline))
    except (tokenize.TokenError, SyntaxError):
        return [content]
    return [token.string for token in tokens if token.type == tokenize.COMMENT]


def _outer_parts(node: ast.AST) -> list[ast.AST]:
    """The parts of a nested scope that run in the scope around it."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        defaults = [item for item in (*node.args.defaults, *node.args.kw_defaults) if item is not None]
        return [*defaults, *getattr(node, "decorator_list", ())]
    if isinstance(node, ast.ClassDef):
        return [*node.bases, *(item.value for item in node.keywords), *node.decorator_list]
    return []


def _eval_names(tree: ast.AST) -> tuple[set[str], set[str]]:
    names, modules = {"eval"}, {"builtins", "__builtins__"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.asname for alias in node.names if alias.name == "builtins" and alias.asname)
        elif isinstance(node, ast.ImportFrom) and node.module == "builtins" and node.level == 0:
            names.update(alias.asname or alias.name for alias in node.names if alias.name == "eval")
    return names, modules


def _builtin_eval(node: ast.AST | None, modules: set[str]) -> bool:
    """Whether ``node`` hands the built-in ``eval`` on: ``builtins.eval`` or ``getattr(builtins, "eval")``."""
    if isinstance(node, ast.Attribute):
        return node.attr == "eval" and isinstance(node.value, ast.Name) and node.value.id in modules
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "getattr"
        and len(node.args) >= 2
        and isinstance(node.args[0], ast.Name)
        and node.args[0].id in modules
        and isinstance(node.args[1], ast.Constant)
        and node.args[1].value == "eval"
    )


def _passed_on(node: ast.AST) -> list[ast.expr | None]:
    """The values ``node`` hands to another name, call or caller."""
    if isinstance(node, ast.Call):
        return [*node.args, *(item.value for item in node.keywords)]
    if isinstance(node, ast.arguments):
        return [*node.defaults, *node.kw_defaults]
    if isinstance(node, ast.Assign) and isinstance(node.value, (ast.Tuple, ast.List)):
        unpacked = any(isinstance(target, (ast.Tuple, ast.List)) for target in node.targets)
        return [*node.value.elts] if unpacked else []
    if isinstance(node, ast.BoolOp):
        return [*node.values]
    if isinstance(node, ast.IfExp):
        return [node.body, node.orelse]
    if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr, ast.Return)):
        return [node.value]
    return []


def _binds_eval(node: ast.Assign | ast.AnnAssign | ast.NamedExpr) -> bool:
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    return any(isinstance(target, ast.Name) and target.id == "eval" for target in targets)


def _own_eval_names(nodes: tuple[ast.AST, ...], modules: set[str]) -> set[int]:
    """Uses of ``eval`` in functions that assign the name, where it is their own variable."""
    own: set[int] = set()
    for function in nodes:
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body: list[ast.AST] = list(function.body)
        uses: list[ast.Name] = []
        shared = False
        builtin = False
        while body:
            node = body.pop()
            shared |= isinstance(node, (ast.Global, ast.Nonlocal, ast.Import, ast.ImportFrom))
            if isinstance(node, ast.Name) and node.id == "eval":
                uses.append(node)
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and _binds_eval(node):
                builtin |= _builtin_eval(node.value, modules)
            nested = isinstance(node, _OWN_SCOPES)
            body.extend(_outer_parts(node) if nested else ast.iter_child_nodes(node))
        if not shared and not builtin and any(isinstance(use.ctx, ast.Store) for use in uses):
            own.update(map(id, uses))
    return own


def python_dynamic_calls(content: str, eval_text: re.Pattern[str], script_text: re.Pattern[str]) -> PythonCalls | None:
    """Read a Python file for calls of the built-in ``eval``, renamed or handed on.

    ``eval_text`` and ``script_text`` match a dynamic call spelled inside a
    string. Such text counts only where the file could run, write or send it.
    """
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(content.removeprefix("\ufeff"))
        nodes = tuple(ast.walk(tree))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None

    names, modules = _eval_names(tree)
    own = _own_eval_names(nodes, modules)

    def is_eval(node: ast.AST | None) -> bool:
        if isinstance(node, ast.Name):
            return node.id in names
        return _builtin_eval(node, modules)

    def hands_on(node: ast.AST | None) -> bool:
        return is_eval(node) and id(node) not in own

    def uses_eval(node: ast.AST) -> bool:
        called = isinstance(node, ast.Call) and is_eval(node.func)
        return called or any(map(hands_on, _passed_on(node)))

    direct = any(map(uses_eval, nodes))
    if not _PYTHON_TEXT_SINK_RE.search(content):
        return PythonCalls(direct, False)
    own_source = _runs_own_source(content)
    docstrings = set() if own_source or _READS_OWN_TEXT_RE.search(content) else _docstrings(tree)
    texts = [
        node.value.decode("latin-1") if isinstance(node.value, bytes) else node.value
        for node in nodes
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)) and id(node) not in docstrings
    ]
    if own_source:
        texts.extend(_comments(content))
    return PythonCalls(direct or any(map(eval_text.search, texts)), any(map(script_text.search, texts)))


def _blank(text: str) -> str:
    return "".join(character if character in _LINE_ENDS else " " for character in text)


def _string_end(content: str, start: int) -> int | None:
    index, quote = start + 1, content[start]
    while index < len(content):
        character = content[index]
        if character == "\\":
            index += 3 if content[index : index + 3] == "\\\r\n" else 2
        elif character == quote:
            return index + 1
        elif character in "\n\r":
            return None
        else:
            index += 1
    return None


def _regex_end(content: str, start: int) -> int | None:
    index, in_class = start + 1, False
    while index < len(content):
        character = content[index]
        if character in _LINE_ENDS:
            return None
        if character == "\\":
            index += 1
            if index < len(content) and content[index] in _LINE_ENDS:
                return None
        elif character == "[":
            in_class = True
        elif character == "]":
            in_class = False
        elif character == "/" and not in_class:
            return index + 1
        index += 1
    return None


def _template_end(content: str, start: int) -> tuple[int, bool] | None:
    """Return where template text stops and whether a ``${`` value starts there."""
    index = start
    while index < len(content):
        if content[index] == "\\":
            index += 2
        elif content[index] == "`":
            return index + 1, False
        elif content.startswith("${", index):
            return index + 2, True
        else:
            index += 1
    return None


class _ScriptReader:
    """Find the comments of one script, and the text inside its literals.

    ``texts`` holds the inside of strings, regular expressions and templates,
    without their marks and without the code of a ``${`` value.

    ``before`` says what a slash would mean at this point: ``"value"`` makes it a
    division, ``"operator"`` starts a regular expression, and ``"unsure"`` stops
    the reading.
    """

    def __init__(self, content: str) -> None:
        self.content = content
        self.comments: list[tuple[int, int]] = []
        self.texts: list[tuple[int, int]] = []
        self.before = "operator"
        self.word = ""
        self.line_broken = False
        self.finished = False
        self.open: list[str] = []

    def _comment(self, start: int, end: int) -> int:
        self.comments.append((start, end))
        return end

    def _literal(self, end: int | None) -> int | None:
        self.before, self.word = "value", ""
        return end

    def _quoted(self, start: int, end: int | None) -> int | None:
        if end is not None:
            self.texts.append((start + 1, end - 1))
        return self._literal(end)

    def _template(self, start: int) -> int | None:
        end = _template_end(self.content, start)
        if end is None:
            return None
        self.texts.append((start, end[0] - (2 if end[1] else 1)))
        self.word = ""
        if end[1]:
            self.open.append("template")
            self.before = "operator"
        else:
            self.before = "value"
        return end[0]

    def _slash(self, index: int) -> int | None:
        content = self.content
        if content.startswith("//", index):
            end = next((at for at in range(index, len(content)) if content[at] in _LINE_ENDS), len(content))
            return self._comment(index, end)
        if content.startswith("/*", index):
            close = content.find("*/", index + 2)
            return None if close == -1 else self._comment(index, close + 2)
        if self.before == "operator":
            return self._quoted(index, _regex_end(content, index))
        # A line end after a value may close the statement, as after ``debugger``.
        if self.before == "unsure" or self.line_broken:
            return None
        self.before, self.word = "operator", ""
        return index + 1

    def _bracket(self, index: int) -> int | None:
        character = self.content[index]
        if character in "([{":
            opening = character
            if character == "(" and self.word in _CONDITION_WORDS:
                opening = "condition"
            elif character == "(" and self.word in _UNSURE_WORDS:
                opening = "unsure"
            self.open.append(opening)
            self.before = "operator"
        else:
            opened = self.open.pop() if self.open else ""
            if character == "}" and opened == "template":
                return self._template(index + 1)
            if opened not in _CLOSES[character]:
                return None
            if opened == "condition":
                self.before = "operator"
            elif opened in {"unsure", "{"}:
                self.before = "unsure"
            else:
                self.before = "value"
        self.word = ""
        return index + 1

    def _name(self, match: re.Match[str]) -> int:
        member = self.word == "."
        # ``value as void / 2`` divides, although ``void /2/`` starts a pattern.
        names_a_type = self.word in {"as", "satisfies"}
        self.word = "" if member else match[0]
        if member:
            self.before = "value"
        elif names_a_type or match[0] in _UNSURE_WORDS:
            self.before = "unsure"
        else:
            self.before = "operator" if match[0] in _REGEX_AFTER_WORDS else "value"
        return match.end()

    def _number(self, match: re.Match[str]) -> int | None:
        return None if _WORD_RE.match(self.content, match.end()) else self._literal(match.end())

    def _step(self, index: int) -> int | None:
        character = self.content[index]
        if character.isspace() or character == "\ufeff":
            return index + 1
        if character in "'\"":
            return self._quoted(index, _string_end(self.content, index))
        if character == "`":
            return self._template(index + 1)
        if character == "/":
            return self._slash(index)
        if character in "()[]{}":
            return self._bracket(index)
        if character == "\\":
            return None
        if self.word != "." and (match := _NUMBER_RE.match(self.content, index)):
            return self._number(match)
        if match := _WORD_RE.match(self.content, index):
            return self._name(match)
        if self.content[index : index + 2] in {"++", "--"}:
            self.before, self.word = "unsure", ""
            return index + 2
        # In TypeScript a mark after a value says it is set: ``total! / 2``. A ``>`` can
        # close a type before a division: ``value as Box<number> / 2``.
        marks_a_value = character == "!" and self.before == "value"
        closes_a_type = character == ">" and not self.content.endswith("=", 0, index)
        self.before = "unsure" if marks_a_value or closes_a_type else "operator"
        self.word = "." if character == "." and not self.content.startswith("...", index) else ""
        return index + (3 if self.content.startswith("...", index) else 1)

    def read(self) -> bool:
        index: int | None = 0
        if self.content.startswith("#!"):
            index = next((at for at, item in enumerate(self.content) if item in _LINE_ENDS), len(self.content))
        while index is not None and index < len(self.content):
            start, comments = index, len(self.comments)
            index = self._step(start)
            piece = self.content[start:index]
            if len(self.comments) > comments or not piece.strip("\ufeff \t"):
                self.line_broken |= any(character in _LINE_ENDS for character in piece)
            else:
                self.line_broken = piece.isspace() and (self.line_broken or piece in _LINE_ENDS)
        self.finished = index is not None
        return self.finished and not self.open


def _blank_spans(content: str, spans: list[tuple[int, int]]) -> str:
    parts: list[str] = []
    offset = 0
    for start, end in spans:
        parts.extend((content[offset:start], _blank(content[start:end])))
        offset = end
    return "".join((*parts, content[offset:]))


def _read_script(content: str, *, markup: bool = True) -> _ScriptReader | None:
    """Read a script. ``markup`` says whether the file type may hold tags as code.

    A plain TypeScript file cannot, so there a mark counts only outside text. The
    first such mark is always read correctly, since only markup misleads the reader.
    """
    if markup and _MARKUP_RE.search(content):
        return None
    reader = _ScriptReader(content)
    if not reader.read():
        return None
    if not markup and _MARKUP_RE.search(content):
        code = _blank_spans(content, sorted(reader.comments + reader.texts))
        if _LEGACY_COMMENT_RE.search(code):
            return None
    return reader


def script_text_spans(content: str) -> list[tuple[int, int]] | None:
    """Where a plain TypeScript file holds comments or literal text, in order."""
    reader = _read_script(content, markup=False)
    return None if reader is None else sorted(reader.comments + reader.texts)


def code_before_tags(content: str) -> tuple[int, list[tuple[int, int]]] | None:
    """How far a TSX file reads as plain TypeScript, and where that part holds text.

    Text between tags follows other rules, so nothing after the first possible tag counts.
    """
    tag = _TAG_START_RE.search(content)
    head = content[: tag.start()] if tag else content
    reader = _ScriptReader(head)
    reader.read()
    if not reader.finished or _LEGACY_COMMENT_RE.search(head):
        return None
    return len(head), sorted(reader.comments + reader.texts)


def _back_over_blanks(code: str, index: int) -> int:
    while index > 0 and code[index - 1].isspace():
        index -= 1
    return index


def _over_blanks(code: str, index: int) -> int:
    while index < len(code) and code[index].isspace():
        index += 1
    return index


def _names_a_key(code: str, start: int, end: int) -> bool:
    """Whether a string is the name in ``{"name": value}`` or ``{["name"]: value}``."""
    before = _back_over_blanks(code, start - 1)
    after = _over_blanks(code, end + 1)
    if code[before - 1 : before] == "[" and code[after : after + 1] == "]":
        before, after = _back_over_blanks(code, before - 1), _over_blanks(code, after + 1)
    return before > 0 and code[before - 1] in "{," and code[after : after + 1] == ":"


def _names_a_property(code: str, start: int, end: int) -> bool:
    """Whether a string is a member or key name. ``code`` has its comments blanked."""
    if start < 1 or code[start - 1] not in "\"'`":
        return False
    if not (_names_a_key(code, start, end) or _names_a_member(code, start)):
        return False
    return bool(_MAY_SPELL_A_NAME_RE.search(code, start, end)) or not _NOT_A_NAME_RE.search(code, start, end)


def _names_a_member(code: str, start: int) -> bool:
    """Whether a string is the name in ``value["name"]``."""
    index = _back_over_blanks(code, start - 1)
    if index < 1 or code[index - 1] != "[":
        return False
    index = _back_over_blanks(code, index - 1)
    optional = code[max(0, index - 2) : index] == "?."
    if optional:
        index = _back_over_blanks(code, index - 2)
    first = index
    while first > 0 and (code[first - 1].isalnum() or code[first - 1] in "_$"):
        first -= 1
    if first == index:
        if index < 1 or code[index - 1] not in ")]":
            return False
    elif not optional and code[first:index] in _WORDS_BEFORE_A_LIST:
        owner = _back_over_blanks(code, first)
        if owner < 1 or code[owner - 1] not in ".#":
            return False
    return True


class _Patterns:
    """Tell ``const { write: w } = pipe``, which names a value, from ``{ write: w }``, which holds one.

    ``code`` has all of its text blanked, so a bracket in a quoted name opens and closes nothing.
    """

    def __init__(self, code: str) -> None:
        self.code = code
        self.starts: list[int] = []
        self.inner: list[int] = []
        self.parents: dict[int, int] = {}
        self.ends: dict[int, int] = {}
        self.known: dict[int, bool] = {-1: False}
        self.classes: dict[int, bool] = {-1: False}
        opened = [-1]
        for match in _BRACKET_RE.finditer(code):
            if match[0] in "([{":
                self.parents[match.start()] = opened[-1]
                opened.append(match.start())
            elif len(opened) > 1:
                self.ends[opened.pop()] = match.end()
            self.starts.append(match.start())
            self.inner.append(opened[-1])

    def names_a_value(self, index: int) -> bool:
        """Whether the innermost bracket around ``index`` belongs to a pattern."""
        bracket = self._around(index)
        chain: list[int] = []
        while bracket not in self.known:
            chain.append(bracket)
            answer = self._what_follows(bracket)
            if answer is not None:
                self.known[bracket] = answer
                break
            bracket = self.parents[bracket]
        found = self.known[bracket]
        self.known.update(dict.fromkeys(chain, found))
        return found

    def _around(self, index: int) -> int:
        at = bisect_left(self.starts, index) - 1
        return self.inner[at] if at >= 0 else -1

    def block(self, index: int) -> tuple[int, int]:
        """Return where the innermost bracket around ``index`` opens and closes."""
        bracket = self._around(index)
        return bracket, self.ends.get(bracket, len(self.code) + 1)

    def in_a_class(self, index: int) -> bool:
        """Whether ``index`` is in the body of a class, where ``this`` is the class or one of its objects."""
        bracket = self._around(index)
        chain: list[int] = []
        while bracket not in self.classes:
            chain.append(bracket)
            if self._opens_a_class(bracket):
                self.classes[bracket] = True
                break
            parent = self.parents[bracket]
            # The name in ``class { [name] = value }`` is read outside the class.
            if self.code[bracket] == "[" and self._opens_a_class(parent):
                parent = self.parents[parent]
            bracket = parent
        found = self.classes[bracket]
        self.classes.update(dict.fromkeys(chain, found))
        return found

    def _opens_a_class(self, bracket: int) -> bool:
        if bracket < 0 or self.code[bracket] != "{":
            return False
        return _CLASS_HEAD_RE.search(self.code[max(0, bracket - _CLASS_HEAD_LENGTH) : bracket]) is not None

    def _what_follows(self, bracket: int) -> bool | None:
        """Read what comes after a bracket closes. ``None`` leaves it to the bracket around it."""
        if bracket not in self.ends:
            return True
        after = _AFTER_A_PATTERN_RE.match(self.code, self.ends[bracket])
        if after is None:
            return False
        if self.code[bracket] == "(":
            return bool(after["body"] or after["typed"])
        if after["inner"]:
            return None
        return not after["body"]


def _names_a_sink(code: str, structure: str) -> bool:
    """Whether a name that runs, writes or sends text is called, here or under another name."""
    patterns: _Patterns | None = None
    aliases: set[str] = set()
    called: set[str] = set()
    for match in _SCRIPT_NAME_RE.finditer(code):
        name = match["name"]
        adds = _SCRIPT_ADDS_RE.search(name)
        if adds and name.find("Script", adds.end()) != -1:
            return True
        if "Context" in name.partition("runIn")[2]:
            return True
        if match["call"]:
            called.add(name)
        if (match["call"] or match["renamed"] or match["alias"]) and _SCRIPT_CALLED_SINK_RE.search(name):
            if not match["alias"]:
                return True
            patterns = patterns or _Patterns(structure)
            if patterns.names_a_value(match.start()):
                aliases.add(match["alias"])
    return not aliases.isdisjoint(called)


def _puts_the_console_back(structure: str, write: re.Match[str]) -> bool:
    """Whether ``console.log = log`` uses a name that only ever held that method."""
    name, method = re.escape(write["saved"]), re.escape(write["method"])
    kept = rf"const\s+{name}\s*=\s*console\s*\.\s*{method}\s*;|console\s*\.\s*{method}\s*=\s*{name}\s*;"
    if name == method:
        kept += rf"|const\s*\{{\s*{name}\s*\}}\s*=\s*console\s*;"
    return re.search(rf"(?<![\w$.]){name}(?![\w$])", re.sub(kept, ";", structure)) is None


def _writes_a_member(code: str, structure: str) -> bool:
    """Whether the file puts a value on an object that another file might hold."""
    if _WRITING_CALL_RE.search(code) or _PATTERN_WRITE_RE.search(structure):
        return True
    own_console = _OWN_CONSOLE_RE.search(structure) is not None
    for match in _MEMBER_WRITE_RE.finditer(structure):
        line = structure.rfind("\n", 0, match.start()) + 1
        if _DECLARED_RE.search(structure[line : match.start()]):
            continue
        name = match.start() - len("console")
        console = None if own_console or name < 0 else _CONSOLE_WRITE_RE.match(structure, name)
        if console is None or (console["saved"] and not _puts_the_console_back(structure, console)):
            return True
    return False


def _made_here(structure: str, patterns: _Patterns, name: str) -> tuple[list[int], list[int]]:
    """Find the blocks where a name only ever holds a list or map that the block makes.

    The second list holds the furthest end of all blocks up to each start.
    """
    word = rf"(?<![\w$.]){re.escape(name)}(?![\w$])"
    made = [match.start("name") for match in re.finditer(rf"\bconst\s+(?P<name>{word}){_MADE_HERE}", structure)]
    if not made:
        return [], []
    known = set(made)
    named = re.compile(
        rf"(?P<declared>\b(?:const|let|var)\s+)?(?P<name>{word})"
        r"(?:(?P<again>\s*(?::[^=;,\n(){}]*)?=(?!=))|(?P<read>\s*(?:\??\.|\[|\()))?"
    )
    # ``for (const item of seen) {`` looks like a list of parameters, yet only reads ``seen``.
    walked = {match.start("name") for match in re.finditer(rf"\bof\s+(?P<name>{word})\s*\)", structure)}
    others: list[int] = []
    for match in named.finditer(structure):
        at = match.start("name")
        if at in known or at in walked:
            continue
        if match["again"] or match["declared"] or (not match["read"] and patterns.names_a_value(at)):
            others.append(at)
    starts: list[int] = []
    ends: list[int] = []
    for start, end in sorted({patterns.block(at) for at in made}):
        if bisect_left(others, start) == bisect_left(others, end):
            starts.append(start)
            ends.append(max(end, ends[-1] if ends else 0))
    return starts, ends


def _fills_a_shared_list(code: str, structure: str, patterns: _Patterns) -> bool:
    """Whether the file adds a value to a list or map that another file might hold."""
    if _INDIRECT_MUTATION_RE.search(code):
        return True
    blocks: dict[str, tuple[list[int], list[int]]] = {}
    for match in _FILLED_RE.finditer(code):
        if match["field"] or _SETS_A_VARIABLE_RE.match(code, max(0, match.start() - len("Deno.env"))):
            continue
        name = match["owner"]
        if not name:
            return True
        if name not in blocks:
            blocks[name] = _made_here(structure, patterns, name)
        starts, ends = blocks[name]
        at = bisect_left(starts, match.start()) - 1
        if at < 0 or ends[at] <= match.start():
            return True
    return False


def _script_gives_text_away(code: str, structure: str) -> bool:
    """Whether another file could get at a value of this one."""
    if _SCRIPT_EXPORT_RE.search(code) or _writes_a_member(code, structure):
        return True
    if re.search(r"\bimport\b", structure) and _calls_with_object(code):
        return True
    patterns = _Patterns(structure)
    if _fills_a_shared_list(code, structure, patterns):
        return True
    return any(not patterns.in_a_class(match.start()) for match in _THIS_RE.finditer(structure))


def _script_uses_text(code: str, structure: str) -> bool:
    if _SCRIPT_TEXT_SINK_RE.search(code) or _SCRIPT_HANDED_ON_RE.search(code) or _names_a_sink(code, structure):
        return True
    return bool(_SCRIPT_REQUEST_RE.search(code) and _SCRIPT_REQUEST_BODY_RE.search(code))


def _unescape(match: re.Match[str]) -> str:
    written = match["point"] or match["four"] or match["two"]
    number = int(written, 16) if written else int(match["octal"], 8) if match["octal"] else None
    if number is not None:
        return chr(number) if number <= 0x10FFFF else ""
    plain = match["plain"]
    return "" if plain[0] in _LINE_ENDS else _CONTROL_ESCAPES.get(plain, plain)


def _spells_a_sink(text: str) -> bool:
    """Whether text that uses escapes names a module or an address that runs text."""
    if "\\" not in text:
        return False
    written = _SCRIPT_ESCAPE_RE.sub(_unescape, text)
    if _SCRIPT_SINK_NAME_RE.search(f'"{written}"'):
        return True
    return _SCRIPT_ADDRESS_RE.search(_NOT_IN_AN_ADDRESS_RE.sub("", written)) is not None


def script_that_can_run(content: str, *, markup: bool = True) -> str | None:
    """Blank the comments of a script, and its text where nothing in the file could run it.

    Text stays in a file that runs, writes or sends text, as it does for Python.
    A string also stays in a file that exports, because another file may run it.
    A unified diff is blanked in any file.
    """
    reader = _read_script(content, markup=markup)
    if reader is None:
        return None
    code = _blank_spans(content, reader.comments)
    texts = [span for span in reader.texts if not _names_a_property(code, *span)]
    # ``quiet`` keeps the names of members and keys. ``structure`` keeps no text at all.
    quiet, structure = _blank_spans(code, texts), _blank_spans(code, reader.texts)
    if (
        _SCRIPT_SINK_NAME_RE.search(code)
        or any(_spells_a_sink(content[start:end]) for start, end in reader.texts)
        or _script_uses_text(quiet, structure)
    ):
        texts = [span for span in texts if _DIFF_TEXT_RE.match(content, *span)]
    elif _script_gives_text_away(quiet, structure):
        # A regular expression only searches, unless the file reads its text back.
        searches = not _PATTERN_TEXT_RE.search(quiet)
        texts = [
            (start, end)
            for start, end in texts
            if (searches and content[start - 1] == "/") or _DIFF_TEXT_RE.match(content, start, end)
        ]
    return _blank_spans(code, texts)

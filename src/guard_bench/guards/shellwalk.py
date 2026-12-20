"""Walking a bash command into a list of simple commands, in execution order.

The walker follows variables, `cd`, aliases and functions that the command itself sets, and it reads both sides of
`&&` and `||`, every branch of an `if` and every `case` arm as if they run. What it records as an `uncertain`
reason is what its code recognises as unresolved; nothing here says which inputs those are, and the README's behaviour
table (generated from `behaviour_cases.py`) shows examples. A command past its step or word-size budget raises
`TooComplex`.

Each simple command becomes a `Cmd`. `checks.py` decides what the commands mean.
"""

from __future__ import annotations

from dataclasses import dataclass
import itertools
import posixpath
import re
import shlex
from typing import Any

from tree_sitter import Node

from .shellenv import (
    DYN,
    TEMP_VARS,
    Env,
    Word,
    expand_tilde,
    is_secret_name,
    join_words,
)
from .shellparse import Parsed, child_by_type, children_by_type, named_children, parse, text_of

MAX_DEPTH = 5
MAX_BRACE = 64
# Budgets. A command that needs more than this many steps, or builds a word longer than MAX_WORD, is not read
# further: it is refused as too complex to check (a loop of loops and a doubling string are plain text).
MAX_STEPS = 4000
MAX_WORD = 4096


class TooComplex(Exception):
    """The command exceeds the walker's step or word-size budget."""
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "ash"}

_WRAPPER_VALUE_FLAGS: dict[str, set[str]] = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-r", "-t", "-U", "--chdir", "--user", "--group"},
    "doas": {"-u", "-C"},
    "env": {"-u", "-C", "-S", "--chdir", "--unset"},
    "nice": {"-n"},
    "ionice": {"-c", "-n", "-p", "--class", "--classdata", "--pid"},
    "stdbuf": {"-i", "-o", "-e"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "exec": {"-a"},
    "command": set(),
    "builtin": set(),
    "nohup": set(),
    "time": {"-f", "-o", "--format", "--output"},
    "setsid": set(),
    "coproc": set(),
}
_PASS_THROUGH_ARG_COUNT = {"timeout": 1}  # positional arguments to skip after the flags

_OR_MASKS = {"true", ":", "echo", "printf", "exit", "continue", "logger", "ignored"}


@dataclass
class Redirect:
    op: str  # ">", ">>", "<", "<<", "<<<", ">&", "&>", "&>>", ">|", "<&", "<>"
    fd: str = ""
    target: Word | None = None
    body: str | None = None  # here-string text or here-document body
    body_expands: bool = False
    secret: bool = False  # the body carries a secret value


@dataclass
class Cmd:
    name: str  # basename of the command after unwrapping sudo, env, time and so on
    args: list[Word]
    prefix_env: dict[str, Word] = None  # type: ignore[assignment]  # an empty dict, set below
    redirects: list[Redirect] = None  # type: ignore[assignment]  # an empty list, set below
    cwd: str | None = None
    pipe_id: int | None = None
    pipe_idx: int = 0
    pipe_len: int = 1
    captured: bool = False  # stdout is consumed by a substitution or assignment
    pipefail: bool = False
    errexit: bool = False
    stmt_id: int = 0
    wrappers: tuple[str, ...] = ()
    via_xargs: bool = False
    text: str = ""
    env: Env | None = None

    def __post_init__(self) -> None:
        if self.prefix_env is None:
            self.prefix_env = {}
        if self.redirects is None:
            self.redirects = []

    @property
    def flag_text(self) -> list[str]:
        return [a.text for a in self.args]


@dataclass
class Scope:
    src: bytes
    env: Env
    captured: bool = False
    pipe: tuple[int, int, int] | None = None
    outer_redirects: list[Redirect] = None  # type: ignore[assignment]  # an empty list, set below

    def __post_init__(self) -> None:
        if self.outer_redirects is None:
            self.outer_redirects = []

    def child(self, **kw: Any) -> "Scope":
        data = dict(src=self.src, env=self.env, captured=self.captured, pipe=self.pipe,
                    outer_redirects=self.outer_redirects)
        data.update(kw)
        return Scope(**data)


# Nodes that the line check does not look inside: a quoted string, a substitution or an expansion may span lines on its
# own, and a here-document's body starts on a later line by design.
_LINE_ATOMS = ("string", "raw_string", "ansi_c_string", "translated_string", "command_substitution",
               "process_substitution", "expansion", "simple_expansion", "arithmetic_expansion")
_LINE_SKIPPED = ("heredoc_body", "heredoc_end", "comment")
# A statement of several lines by design. The check of a redirected statement takes each as one unit, so that a redirect
# after its closing word is compared with the closing word and not with the lines inside; the commands inside are checked
# when the walker reaches them.
_LINE_COMPOUND = ("for_statement", "c_style_for_statement", "while_statement", "if_statement", "case_statement",
                  "compound_statement", "subshell", "function_definition")
_ANSI_ESC = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"', "a": "\a", "b": "\b",
             "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v", "?": "?"}


def consumes_next(word: str, value_flags: set[str]) -> bool:
    """Whether an option word takes the next word as its value: `-n` does; a bundle such as `-0n` or `-iu` does when
    its last letter takes a value; `-nX` has its value attached."""
    if word in value_flags:
        return True
    if word.startswith("--") or len(word) <= 2:
        return False
    for k, ch in enumerate(word[1:]):
        if "-" + ch in value_flags:
            return k == len(word) - 2
    return False


UNDECODED_ESCAPE = "a control escape the guard does not decode"


class UndecodedEscape(Exception):
    """Raised by `decode_ansi_c` for an escape that it does not decode as the shell does: the walker answers
    "uncertain" and does not guess the text."""


DECODE_MODES = ("ansi", "format", "echo", "printf-b")


def decode_ansi_c(body: str, mode: str = "ansi") -> str:
    """The text that bash prints for an escaped string, in one of four modes: a `$'...'` string and a printf format
    (`ansi`, `format`), `echo -e` (`echo`) and `printf %b` (`printf-b`).

    Decoded in every mode: `\\a \\b \\e \\E \\f \\n \\r \\t \\v \\\\`, `\\xHH`, `\\uHHHH` and `\\UHHHHHHHH`. The modes differ as bash
    does: `$'...'` and a format also decode `\\' \\" \\?` and an octal escape of one to three digits (`\\0134` is `\\013`
    and a 4), `printf %b` takes `\\0` and up to three digits and also `\\NNN`, and `echo -e` takes only `\\0` and up to three
    digits, so `echo -e '\\134'` prints the four characters. An octal value is cut to its low byte, as bash does.

    Not decoded, answered uncertain: `\\c` in any mode (it raises `UndecodedEscape`). Where this function and bash
    differ for another escape, the comparison test in `tests/test_release_read_6.py` shows it for the escapes it tries
    (the tests list them); no claim is made for an escape that test does not try."""
    if mode not in DECODE_MODES:
        raise ValueError(mode)
    quote_escapes = mode in ("ansi", "format")
    out: list[str] = []
    i = 0
    while i < len(body):
        ch = body[i]
        if ch != "\\" or i + 1 >= len(body):
            out.append(ch)
            i += 1
            continue
        nxt = body[i + 1]
        if nxt == "c":
            raise UndecodedEscape(body[i : i + 3])
        if nxt == "0" and mode in ("echo", "printf-b"):
            m = re.match(r"[0-7]{0,3}", body[i + 2 : i + 5])
            assert m
            out.append(chr(int(m.group(0) or "0", 8) & 0xFF))
            i += 2 + len(m.group(0))
        elif nxt in "01234567" and mode != "echo":
            m = re.match(r"[0-7]{1,3}", body[i + 1 : i + 4])
            assert m
            out.append(chr(int(m.group(0), 8) & 0xFF))
            i += 1 + len(m.group(0))
        elif nxt in "'\"?" and not quote_escapes:
            out.append(body[i : i + 2])
            i += 2
        elif nxt in _ANSI_ESC:
            out.append(_ANSI_ESC[nxt])
            i += 2
        elif nxt == "x" and re.match(r"[0-9a-fA-F]{1,2}", body[i + 2 : i + 4]):
            m = re.match(r"[0-9a-fA-F]{1,2}", body[i + 2 : i + 4])
            assert m
            out.append(chr(int(m.group(0), 16)))
            i += 2 + len(m.group(0))
        elif nxt in "uU" and re.match(r"[0-9a-fA-F]{1,%d}" % (4 if nxt == "u" else 8), body[i + 2 : i + 10]):
            m = re.match(r"[0-9a-fA-F]{1,%d}" % (4 if nxt == "u" else 8), body[i + 2 : i + 10])
            assert m
            code = int(m.group(0), 16)
            out.append(chr(code) if code <= 0x10FFFF else "�")
            i += 2 + len(m.group(0))
        else:
            out.append(body[i : i + 2])
            i += 2
    return "".join(out)


_PRINTF_TOKEN = re.compile(r"%%|%[sbdi]|%")
_TIME_COMPOUND = ("{", "(", "((", "[[", "if", "for", "while", "until", "case", "select", "function", "coproc")


def render_printf(fmt: str, args: list[str]) -> str | None:
    """What `printf FMT ARGS...` writes when the format, as typed, holds only `%s`, `%b`, `%d`, `%i` and `%%`, each
    written with no flag, width or precision. The raw format is scanned for `%` before anything is decoded, and the
    function returns None (the walker answers uncertain) when that scan finds a `%` that is not one of those five: a flag,
    a width or precision (`%5s`, `%.2s`), a star (`%*s`), another conversion letter, a `%` followed by something else,
    and a `%` at the end. It also returns None when an escape in the text between the conversions decodes to a `%`
    (`\\x25`, `\\045`, `\\45`), because the shell prints that `%` and does not start a conversion with it. The text
    between the conversions is decoded as a printf format (`decode_ansi_c`), so an ordinary escape such as `\\n` is
    rendered. A format of another shape may be read differently by the shell."""
    pieces: list[tuple[str, str]] = []  # ("text", text) or ("spec", letter)
    i = 0
    for m in _PRINTF_TOKEN.finditer(fmt):
        text = decode_ansi_c(fmt[i : m.start()], "format")
        if "%" in text:
            return None  # an escape wrote a percent sign: the shell prints it, the walker would read a conversion
        pieces.append(("text", text))
        i = m.end()
        token = m.group(0)
        if token == "%%":
            pieces.append(("text", "%"))
        elif token == "%":
            return None
        else:
            pieces.append(("spec", token[1]))
    text = decode_ansi_c(fmt[i:], "format")
    if "%" in text:
        return None
    pieces.append(("text", text))
    n_specs = sum(1 for kind, _ in pieces if kind == "spec")
    queue = list(args)
    out: list[str] = []
    while True:
        for kind, value in pieces:
            if kind == "text":
                out.append(value)
                continue
            arg = queue.pop(0) if queue else ""
            if value == "s":
                out.append(arg)
            elif value == "b":
                out.append(decode_ansi_c(arg, "printf-b"))
            else:
                out.append(arg if arg.lstrip("-").isdigit() else "0")
        if not queue or n_specs == 0:
            return "".join(out)


def literal_output(cmd: "Cmd") -> str | None:
    """The text an `echo`, `printf` or `cat <<EOF` writes when every argument is known, else None."""
    if any(not a.literal for a in cmd.args):
        return None
    texts = [a.text for a in cmd.args]
    if cmd.name == "echo":
        escapes = False
        while texts and re.fullmatch(r"-[neE]+", texts[0]):
            for letter in texts.pop(0)[1:]:  # bash reads the letters of a flag word from left to right
                if letter == "e":
                    escapes = True
                elif letter == "E":
                    escapes = False
        out = " ".join(texts)
        return decode_ansi_c(out, "echo") if escapes else out
    if cmd.name == "printf":
        if not texts:
            return ""
        if texts[0].startswith("-"):
            return None  # `-v`, `--` and other options: the format is not the first word
        return render_printf(texts[0], texts[1:])
    if cmd.name == "cat":
        for r in cmd.redirects:
            if r.op in ("<<", "<<<") and r.body is not None:
                return r.body
    return None


@dataclass
class ShellOptions:
    script_from_c: bool = False  # `-c`: the first word after the options is the script
    stdin_flag: bool = False  # `-s`: read the script from stdin even with arguments
    errexit: bool = False
    pipefail: bool = False
    rest: list[str] = None  # type: ignore[assignment]  # the words after the options, set below

    def __post_init__(self) -> None:
        if self.rest is None:
            self.rest = []


def shell_options(flags: list[str]) -> ShellOptions:
    """Read the options a shell was started with, including long ones (`--norc`) and `-o name`."""
    opts = ShellOptions()
    i = 0
    while i < len(flags):
        f = flags[i]
        if f in ("-o", "+o") and i + 1 < len(flags):
            if f == "-o":
                opts.pipefail = opts.pipefail or flags[i + 1] == "pipefail"
                opts.errexit = opts.errexit or flags[i + 1] == "errexit"
            i += 2
        elif f in ("-O", "+O", "--rcfile", "--init-file") and i + 1 < len(flags):
            i += 2
        elif f == "--":
            i += 1
            break
        elif f.startswith("--"):
            i += 1
        elif f[:1] in "-+" and len(f) > 1:
            if f[0] == "-":
                opts.script_from_c = opts.script_from_c or "c" in f[1:]
                opts.stdin_flag = opts.stdin_flag or "s" in f[1:]
                opts.errexit = opts.errexit or "e" in f[1:]
            if f[-1] in "oO" and i + 1 < len(flags):
                # a bundle that ends in `o` or `O` (`-euo pipefail`) takes the next word as the option's name
                if f[-1] == "o" and f[0] == "-":
                    opts.pipefail = opts.pipefail or flags[i + 1] == "pipefail"
                    opts.errexit = opts.errexit or flags[i + 1] == "errexit"
                i += 2
            else:
                i += 1
        else:
            break
    opts.rest = flags[i:]
    return opts


def _unescape_unquoted(text: str) -> str:
    return re.sub(r"\\(.)", r"\1", text.replace("\\\n", ""), flags=re.S)


def _unescape_dquoted(text: str) -> str:
    text = text.replace("\\\n", "")
    return re.sub(r'\\([\\"$`])', r"\1", text)


_FORWARD_ALL = re.compile(r'"?\$(?:@|\*|\{@\}|\{\*\})"?')  # "$@", $@, "${@}", "$*" and the like
_ARRAY_ALL = re.compile(r'"?\$\{([A-Za-z_]\w*)\[[@*]\]\}"?')  # "${name[@]}" and ${name[*]}
_EXP_NAME = re.compile(r"^(?P<name>[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*?$!#-])(?P<sub>\[[^\]]*\])?(?P<rest>.*)$", re.S)


class Walker:
    def __init__(self, workspace: str, home: str, strip: bool = False) -> None:
        self.workspace = workspace
        self.home = home
        self.strip = strip  # read every backslash-newline as removed (the second reading, see ShellGuard)
        self.saw_pair = False  # some text this walker parsed, typed or decoded, held a backslash-newline pair
        self.cmds: list[Cmd] = []
        self.uncertain: list[str] = []
        self.pipelines: dict[int, list[Cmd]] = {}
        self.ops: dict[int, str] = {}
        self.lost: set[int] = set()
        self._stmt = 0
        self._pipe = 0
        self._tmp = itertools.count(1)
        self.steps = 0
        self._wrap_cwd: Word | None = None
        self._split_string = False

    def tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise TooComplex("steps")

    def cap(self, word: Word) -> Word:
        if len(word.text) > MAX_WORD:
            raise TooComplex("word")
        return word

    # ------------------------------------------------------------------ entry points
    def parse_text(self, text: str) -> Parsed:
        """The place where the walker parses a text: the command as typed and the scripts it finds inside it (the text of
        `bash -c`, `eval`, a here-string, a trap). It notes a backslash-newline pair, whether it was typed or exists
        only after a `$'...'` string was decoded, so that `ShellGuard` reads the command a second time with the pairs
        removed. A test checks that this is the only call into the parser."""
        if "\\\n" in text:
            self.saw_pair = True
        return parse(text, strip=self.strip)

    def run_text(self, text: str, env: Env | None = None) -> bool:
        """Parse and walk `text`. Returns False if it could not be parsed."""
        parsed = self.parse_text(text)
        if not parsed.ok:
            self.uncertain.append(parsed.error)
            return False
        self.run_parsed(parsed, env or Env(self.workspace, self.home))
        return True

    def run_parsed(self, parsed: Parsed, env: Env) -> None:
        assert parsed.root is not None
        scope = Scope(parsed.src, env)
        self.statements(parsed.root, scope)

    def nested_text(self, text: str, scope: Scope) -> None:
        if scope.env.depth >= MAX_DEPTH:
            self.uncertain.append("nesting-too-deep")
            return
        parsed = self.parse_text(text)
        if not parsed.ok:
            self.uncertain.append(f"nested-{parsed.error}")
            return
        env = scope.env.copy()
        env.depth += 1
        assert parsed.root is not None
        self.statements(parsed.root, scope.child(src=parsed.src, env=env))

    # ------------------------------------------------------------------ statements
    def statements(self, node: Node, scope: Scope, cond_to_body: bool = False) -> None:
        """Walk the statement children of a program or block, in order."""
        kids = list(node.children)
        for i, kid in enumerate(kids):
            if not kid.is_named or kid.type in ("comment", "file_redirect", "heredoc_redirect"):
                continue
            op = ";"
            if i + 1 < len(kids) and not kids[i + 1].is_named and kids[i + 1].type in (";", "&", ";;", "&&", "||"):
                op = kids[i + 1].type
            self.statement(kid, scope, op)

    def statement(self, node: Node, scope: Scope, op_after: str = ";") -> None:
        if node.type == "list":
            items = self._flatten(node)
            for idx, (stmt, op) in enumerate(items):
                use_op = op if op else op_after
                nxt_masks = False
                if op == "||" and idx + 1 < len(items):
                    nxt_masks = self._masks_failure(items[idx + 1][0], scope)
                self._stmt += 1
                sid = self._stmt
                self.ops[sid] = use_op
                if nxt_masks:
                    self.lost.add(sid)
                after_or = idx > 0 and items[idx - 1][1] == "||"
                cwd_before = scope.env.cwd
                self.single(stmt, scope)
                if after_or and scope.env.cwd != cwd_before:
                    scope.env.cwd = None  # `cd A || cd B`: the shell may be in either place afterwards
            return
        self._stmt += 1
        self.ops[self._stmt] = op_after
        self.single(node, scope)

    def _flatten(self, node: Node) -> list[tuple[Node, str]]:
        kids = [c for c in node.children]
        if len(kids) != 3:
            return [(c, "") for c in kids if c.is_named]
        left, op, right = kids
        out: list[tuple[Node, str]] = []
        if left.type == "list":
            out.extend(self._flatten(left))
        else:
            out.append((left, ""))
        out[-1] = (out[-1][0], op.type)
        out.append((right, ""))
        return out

    def _masks_failure(self, node: Node, scope: Scope) -> bool:
        text = text_of(node, scope.src).strip().lstrip("(").strip()
        first = re.split(r"\s", text, maxsplit=1)[0] if text else ""
        return first.strip("'\"") in _OR_MASKS

    def single(self, node: Node, scope: Scope) -> None:
        self.tick()
        t = node.type
        if t == "command":
            self.simple(node, scope, [])
        elif t == "pipeline":
            self.pipeline(node, scope)
        elif t == "redirected_statement":
            self.redirected(node, scope)
        elif t == "list":
            self.statement(node, scope)
        elif t == "negated_command":
            for c in named_children(node):
                self.single(c, scope)
        elif t == "variable_assignment":
            self.assignment(node, scope)
        elif t == "variable_assignments":
            for c in named_children(node):
                self.assignment(c, scope)
        elif t == "declaration_command":
            self.declaration(node, scope, [])
        elif t == "unset_command":
            for c in named_children(node):
                scope.env.vars.pop(text_of(c, scope.src), None)
        elif t == "subshell":
            self.statements(node, scope.child(env=scope.env.copy()))
        elif t in ("compound_statement", "do_group"):
            self.statements(node, scope)
        elif t == "function_definition":
            names = [c for c in node.children if c.type == "word"]
            body = [c for c in named_children(node) if c.type != "word"]
            if names and body:
                scope.env.funcs[text_of(names[0], scope.src)] = (body[-1], scope.src)
            self.check_redirect_lines(node, body[-1] if body else None, scope)
        elif t == "if_statement":
            self.if_statement(node, scope)
        elif t in ("while_statement", "until_statement"):
            self.while_statement(node, scope)
        elif t == "for_statement":
            self.for_statement(node, scope)
        elif t in ("c_style_for_statement", "select_statement"):
            for c in named_children(node):
                if c.type in ("compound_statement", "do_group"):
                    self.statements(c, scope)
        elif t == "case_statement":
            self.case_statement(node, scope)
        elif t == "test_command":
            self.expansions_in(node, scope)
        elif t == "comment":
            return
        else:
            self.uncertain.append(f"unsupported-syntax:{t}")
            for c in named_children(node):
                self.single(c, scope)

    # ------------------------------------------------------------------ control flow
    def if_statement(self, node: Node, scope: Scope) -> None:
        in_condition = False
        for kid in node.children:
            if kid.type == "if":
                in_condition = True
            elif kid.type in ("then", "elif", "else"):
                in_condition = kid.type == "elif"
            elif kid.type in ("elif_clause", "else_clause"):
                self.if_statement(kid, scope)
            elif kid.is_named and kid.type != "comment":
                self._stmt += 1
                self.ops[self._stmt] = "&&" if in_condition else ";"
                self.single(kid, scope)

    def while_statement(self, node: Node, scope: Scope) -> None:
        for kid in node.children:
            if kid.type == "do_group":
                self.statements(kid, scope)
            elif kid.is_named:
                self._stmt += 1
                self.ops[self._stmt] = "&&"
                self.single(kid, scope)

    def for_statement(self, node: Node, scope: Scope) -> None:
        var = child_by_type(node, "variable_name")
        body = child_by_type(node, "do_group")
        values: list[Word] = []
        seen_in = False
        for kid in node.children:
            if kid.type == "in":
                seen_in = True
            elif seen_in and kid.is_named and kid.type != "do_group":
                values.extend(self.resolve(kid, scope))
        if body is None:
            return
        name = text_of(var, scope.src) if var is not None else ""
        if name and values and len(values) <= 20 and all(v.literal for v in values):
            for value in values:
                scope.env.vars[name] = value
                self.statements(body, scope)
            return
        if name:
            scope.env.vars[name] = Word(DYN, secret=is_secret_name(name))
        self.statements(body, scope)

    def case_statement(self, node: Node, scope: Scope) -> None:
        self.expansions_in(child_by_type(node, "word", "string", "simple_expansion", "expansion") or node, scope)
        for item in children_by_type(node, "case_item"):
            after_paren = False
            for kid in item.children:
                if kid.type == ")":
                    after_paren = True
                elif after_paren and kid.is_named:
                    self.statement(kid, scope)

    def expansions_in(self, node: Node, scope: Scope) -> None:
        self.subs_in(node, scope)

    def subs_in(self, node: Node, scope: Scope) -> bool:
        """Read the command substitutions inside `node` (a here-document body, a default value, an
        arithmetic expression, a subscript). Returns whether one of them carries a secret."""
        secret = False
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type in ("command_substitution", "process_substitution"):
                secret = any(w.secret for w in self.resolve(n, scope)) or secret
                continue
            stack.extend(n.children)
        return secret

    # ------------------------------------------------------------------ pipelines and redirects
    def pipeline(self, node: Node, scope: Scope) -> None:
        stages = [c for c in node.children if c.is_named]
        self._pipe += 1
        pid = self._pipe
        n = len(stages)
        group: list[Cmd] = []
        self.pipelines[pid] = group
        for idx, stage in enumerate(stages):
            inner = scope.child(pipe=(pid, idx, n), env=scope.env.copy())
            start = len(self.cmds)
            self.single(stage, inner)
            group.extend(self.cmds[start:])
        self._pipe_to_shell(pid, scope)

    def _pipe_to_shell(self, pid: int, scope: Scope) -> None:
        """A shell that reads its script from the stage before it: read that script when it is plain text."""
        stages = self.pipelines[pid]
        for cmd in stages:
            if cmd.name not in SHELLS or cmd.pipe_idx == 0 or cmd.pipe_id != pid:
                continue
            opts = shell_options([a.text for a in cmd.args])
            if opts.script_from_c:
                continue  # the script is the -c argument; stdin is data
            if opts.rest and not opts.stdin_flag:
                continue  # runs a script file
            prev = [c for c in stages if c.pipe_idx == cmd.pipe_idx - 1]
            try:
                script = literal_output(prev[-1]) if prev else None
            except UndecodedEscape:
                self.uncertain.append(UNDECODED_ESCAPE)
                continue
            if script is None:
                self.uncertain.append("pipe-to-shell")
            else:
                self.nested_text(script, scope)

    def redirected(self, node: Node, scope: Scope) -> None:
        self.check_lines(node, scope, _LINE_COMPOUND)  # a loop or a group over several lines is one unit; its commands are read on their own
        body = None
        redirs: list[Redirect] = []
        extra: list[Node] = []
        for kid in node.children:
            if kid.type in ("file_redirect", "herestring_redirect"):
                redirs.extend(self.redirect(kid, scope))
            elif kid.type == "heredoc_redirect":
                redirs.extend(self.heredoc_redirect(kid, scope, extra))
            elif kid.is_named and body is None:
                body = kid
        start = len(self.cmds)
        if body is None:
            # A bare redirection such as `> file` empties the file, like `: > file`; `$(< file)` reads it, like cat.
            reads = any(r.op == "<" for r in redirs) and not any(r.op in (">", ">>", ">|") for r in redirs)
            self.record(Cmd("cat" if reads else ":", [], {}, redirs + scope.outer_redirects), scope, node)
        elif body.type == "command":
            self.simple(body, scope, redirs)
        elif body.type == "declaration_command":
            self.declaration(body, scope, redirs)
        else:
            self.single(body, scope.child(outer_redirects=scope.outer_redirects + redirs))
        self.finish_extra(extra, start, scope)

    def finish_extra(self, extra: list[Node], start: int, scope: Scope) -> None:
        """Statements the grammar nests inside a here-document line: `cat <<EOF | tee f` and `&& next`."""
        for more in extra:
            first = more.children[0] if more.children else None
            if more.type == "pipeline" and first is not None and first.type == "|":
                head = self.cmds[start:]
                stages = [c for c in more.children if c.is_named]
                self._pipe += 1
                pid = self._pipe
                for cmd in head:
                    cmd.pipe_id, cmd.pipe_idx, cmd.pipe_len = pid, 0, len(stages) + 1
                group = list(head)
                self.pipelines[pid] = group
                for i, stage in enumerate(stages):
                    mark = len(self.cmds)
                    self.single(stage, scope.child(pipe=(pid, i + 1, len(stages) + 1), env=scope.env.copy()))
                    group.extend(self.cmds[mark:])
                self._pipe_to_shell(pid, scope)
            else:
                self.statement(more, scope)

    def redirect(self, node: Node, scope: Scope) -> list[Redirect]:
        fd = ""
        op = ""
        target_node = None
        for kid in node.children:
            if kid.type == "file_descriptor":
                fd = text_of(kid, scope.src)
            elif not kid.is_named and not op and kid.type not in ('"', "'"):
                op = kid.type
            elif kid.is_named:
                target_node = kid
        if node.type == "herestring_redirect":
            word = self.resolve_one(target_node, scope) if target_node is not None else Word("")
            return [Redirect("<<<", fd, None, word.text if word.literal else None, False, word.secret)]
        word = self.resolve_one(target_node, scope) if target_node is not None else Word("")
        return [Redirect(op or ">", fd, word)]

    def heredoc_redirect(self, node: Node, scope: Scope, extra: list[Node]) -> list[Redirect]:
        out: list[Redirect] = []
        start = child_by_type(node, "heredoc_start")
        expands = True
        if start is not None:
            raw = text_of(start, scope.src)
            expands = not (raw.startswith("'") or raw.startswith('"') or raw.startswith("\\"))
        body_node = child_by_type(node, "heredoc_body")
        body = text_of(body_node, scope.src) if body_node is not None else ""
        leaks = expands and any(
            is_secret_name(m.group(1) or m.group(3))
            for m in re.finditer(r"\$(?:\{([A-Za-z_]\w*)((?:[^}+?]|:[^}+?])*)\}|([A-Za-z_]\w*))", body)
        )  # ${NAME}, ${NAME:0:4}, $NAME; not the tests ${NAME:+x} and ${NAME:?x}
        if expands and body_node is not None:
            # An unquoted here-document runs the commands inside `$(...)` and backticks.
            leaks = self.subs_in(body_node, scope) or leaks
        out.append(Redirect("<<", "", None, body, expands, leaks))
        for kid in node.children:
            if kid.type in ("file_redirect", "herestring_redirect"):
                out.extend(self.redirect(kid, scope))
            elif kid.type in ("command", "pipeline", "list", "redirected_statement"):
                extra.append(kid)
        return out

    # ------------------------------------------------------------------ assignments, declarations
    def assignment(self, node: Node, scope: Scope) -> tuple[str, Word] | None:
        name_node = child_by_type(node, "variable_name", "subscript")
        if name_node is None:
            return None
        name = text_of(name_node, scope.src)
        if name_node.type == "subscript":
            self.subs_in(name_node, scope)  # a[$(...)]=1 runs the substitution
            name = name.split("[", 1)[0]
        value_nodes = [c for c in named_children(node) if c is not name_node]
        if not value_nodes:
            word = Word("")
        elif value_nodes[0].type == "array":
            word = Word(DYN)
            elements: list[Word] = []
            for kid in named_children(value_nodes[0]):
                elements.extend(self.resolve(kid, scope.child(captured=True)))
            scope.env.arrays[name] = elements
        else:
            word = self.resolve_one(value_nodes[0], scope.child(captured=True))
        if "+=" in text_of(node, scope.src)[: len(name) + 3]:
            old = scope.env.vars.get(name, Word(DYN))
            word = self.cap(join_words([old, word]))
        self.note_ifs(name, word)
        scope.env.vars[name] = word
        return name, word

    def note_ifs(self, name: str, word: Word) -> None:
        """A new IFS that splits somewhere other than at white space; an empty one (`IFS= read -r line`) splits nowhere."""
        if name == "IFS" and not (word.literal and not word.text.strip(" \t\n")):
            self.uncertain.append("ifs-changed")

    def declaration(self, node: Node, scope: Scope, redirs: list[Redirect]) -> None:
        keyword = ""
        args: list[Word] = []
        for kid in node.children:
            if not kid.is_named and not keyword:
                keyword = kid.type
            elif kid.type == "variable_assignment":
                got = self.assignment(kid, scope)
                if got:
                    args.append(Word(f"{got[0]}={got[1].text}", got[1].secret))
            elif kid.is_named:
                args.extend(self.resolve(kid, scope))
        if not keyword:
            keyword = "export"
        if keyword in ("declare", "local", "typeset") and any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", a.text) for a in args):
            self.uncertain.append("nameref")  # `declare -n ref=target`: a name that stands for another variable
        self.record(Cmd(keyword, args, {}, redirs + scope.outer_redirects), scope, node)

    # ------------------------------------------------------------------ simple commands
    def check_lines(self, node: Node, scope: Scope, units: tuple[str, ...] = ()) -> None:
        """The grammar sometimes joins the words of the next line into a command (a pipeline of more than a pair of
        stages, a new line and a line that ends in `||`; an empty pair of backticks). Walk the leaves of a command and of
        its redirects and name, in order, and answer "uncertain" when a leaf starts on a later line than the leaf before
        it with no backslash-newline between, or when one `word` holds a new line that no backslash precedes (a second
        line that starts with a backslash). A here-document body is skipped, and the words after its delimiter are
        walked. `units` names statement types that the walk takes as one leaf (a loop or a group before a redirect); the
        commands inside them are checked when the walker reaches them. The forms that are tested are in
        `found_by_read_6` to `found_by_read_9`; a shape that the grammar joins elsewhere is not seen."""
        previous: Node | None = None
        comment_between = False  # a comment ends at its line, whatever backslash it holds
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.type == "comment":
                comment_between = True
                continue
            if cur.type in _LINE_SKIPPED:
                continue
            if cur.type in _LINE_ATOMS or cur.type in units or cur.child_count == 0:
                if cur.is_named:
                    if cur.type == "word" and re.search(rb"(?<!\\)\n", scope.src[cur.start_byte : cur.end_byte]):
                        self.uncertain.append("command-spans-lines")  # the grammar made one word of two lines (`a` new line `\rm`)
                    joined = b"\\\n" in scope.src[previous.end_byte : cur.start_byte] if previous is not None else False
                    if previous is not None and cur.start_point[0] > previous.end_point[0] and (comment_between or not joined):
                        self.uncertain.append("command-spans-lines")
                    previous = cur
                    comment_between = False
                continue
            stack.extend(reversed(cur.children))

    def check_redirect_lines(self, node: Node, body: Node | None, scope: Scope) -> None:
        """The redirects after the body of a function definition: each is compared with the line it follows."""
        previous = body
        for kid in node.children:
            if kid.type not in ("file_redirect", "herestring_redirect", "heredoc_redirect"):
                continue
            self.check_lines(kid, scope)
            if previous is not None and kid.start_point[0] > previous.end_point[0] and b"\\\n" not in scope.src[previous.end_byte : kid.start_byte]:
                self.uncertain.append("command-spans-lines")
            previous = kid

    def simple(self, node: Node, scope: Scope, redirs: list[Redirect]) -> None:
        prefix: dict[str, Word] = {}
        name_node = None
        arg_nodes: list[Node] = []
        extra: list[Node] = []
        redirs = list(redirs)
        self.check_lines(node, scope)
        kids = list(node.children)
        glued: dict[int, str] = {}  # a number that touches the redirect after it is that redirect's file descriptor
        for pos, kid in enumerate(kids[:-1]):
            nxt = kids[pos + 1]
            if kid.type == "number" and nxt.type in ("herestring_redirect", "file_redirect") and kid.end_byte == nxt.start_byte:
                glued[pos + 1] = text_of(kid, scope.src)
        for pos, kid in enumerate(kids):
            if kid.type == "number" and pos + 1 in glued:
                continue
            if kid.type == "variable_assignment":
                got = self.assignment_value(kid, scope)
                if got:
                    prefix[got[0]] = got[1]
            elif kid.type == "command_name":
                name_node = kid
            elif kid.type in ("file_redirect", "herestring_redirect"):
                got_redirects = self.redirect(kid, scope)
                if pos in glued:
                    for r in got_redirects:
                        r.fd = r.fd or glued[pos]
                redirs.extend(got_redirects)
            elif kid.type == "heredoc_redirect":
                redirs.extend(self.heredoc_redirect(kid, scope, extra))
            elif kid.is_named and name_node is not None:
                arg_nodes.append(kid)
        if name_node is None:
            # Only assignments: they take effect in this shell.
            for kid in node.children:
                if kid.type == "variable_assignment":
                    self.assignment(kid, scope)
            return
        inner = named_children(name_node)
        name_words = self.resolve(inner[0], scope) if inner else [Word(text_of(name_node, scope.src))]
        args: list[Word] = []
        for a in arg_nodes:
            args.extend(self.resolve(a, scope))
        # A command name that expands to several words ("$@" inside a function) runs the first one, with the
        # rest as its first arguments; one that expands to nothing leaves the first argument as the command.
        words = name_words + args
        if not words:
            return
        start = len(self.cmds)
        self.dispatch(words[0], words[1:], prefix, redirs + scope.outer_redirects, scope, node)
        self.finish_extra(extra, start, scope)

    def assignment_value(self, node: Node, scope: Scope) -> tuple[str, Word] | None:
        name_node = child_by_type(node, "variable_name", "subscript")
        if name_node is None:
            return None
        if name_node.type == "subscript":
            self.subs_in(name_node, scope)
        value_nodes = [c for c in named_children(node) if c is not name_node]
        word = self.resolve_one(value_nodes[0], scope.child(captured=True)) if value_nodes else Word("")
        self.note_ifs(text_of(name_node, scope.src), word)
        return text_of(name_node, scope.src), word

    def dispatch(self, name: Word, args: list[Word], prefix: dict[str, Word], redirs: list[Redirect],
                 scope: Scope, node: Node) -> None:
        wrappers: list[str] = []
        via_xargs = False
        self._wrap_cwd = None
        self._split_string = False
        for _ in range(6):
            if name.dynamic:
                self.uncertain.append("dynamic-command-name")
                return
            if re.search(r"\s", name.text):
                # A name such as "git reset --hard" came from a variable: the shell would split it into
                # a command and arguments, which the walker does not do.
                self.uncertain.append("command-name-with-spaces")
                return
            base = posixpath.basename(name.text)
            if base in scope.env.aliases and name.text == base:
                value = scope.env.aliases[base]
                if (re.search(r"[;&|<>()\n`$]", value) or value.lstrip().startswith("!") or value != value.rstrip()
                        or re.match(r"\s*[A-Za-z_]\w*=", value)):
                    # an operator, a substitution or an expansion, a leading `!` or assignment, or a trailing blank
                    # (which makes the next word an alias too): `shlex` does not read these as the shell does
                    self.uncertain.append("alias-with-operator")
                    return
                try:
                    expansion = shlex.split(scope.env.aliases[base]) if scope.env.aliases[base].strip() else []
                except ValueError:
                    self.uncertain.append("alias-with-operator")  # a value that ends in a backslash or holds an open quote
                    return
                if not expansion:
                    return
                name = Word(expansion[0])
                args = [Word(x) for x in expansion[1:]] + args
                continue
            if base in scope.env.funcs and name.text == base and not wrappers:
                # (`command f` and `env f` skip the function and run the program of that name)
                if scope.env.depth >= MAX_DEPTH:
                    self.uncertain.append("nesting-too-deep")
                    return
                self.call_function(base, args, scope.child(outer_redirects=redirs))
                return
            if base in _WRAPPER_VALUE_FLAGS:
                unwrapped = self.unwrap(base, args, prefix)
                if unwrapped is None:
                    break
                wrappers.append(base)
                if not unwrapped:
                    if base == "env" and not self._split_string:
                        # `env` with no command prints the environment.
                        self.record(Cmd("env", [], dict(prefix), redirs, wrappers=tuple(wrappers)), scope, node)
                    return
                name, args = unwrapped[0], unwrapped[1:]
                continue
            if base == "xargs":
                inner = self.unwrap_xargs(args)
                if inner is None:
                    break
                if not inner:
                    break  # `xargs` with no command runs echo; it is read as xargs itself
                wrappers.append("xargs")
                via_xargs = True
                name, args = inner[0], inner[1:]
                continue
            break
        else:
            self.uncertain.append("wrapper-nesting-too-deep")  # a command under more wrappers than the walker follows
            return
        base = posixpath.basename(name.text) if not name.dynamic else ""
        if not base:
            self.uncertain.append("dynamic-command-name")
            return
        if base == "find":
            self.find_exec(args, scope, node)
        words = [a.text for a in args]
        if base in ("declare", "local", "typeset") and any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", t) for t in words):
            self.uncertain.append("nameref")  # `builtin declare -n r=t`, `command declare -n ...`
        if "IFS" in prefix:
            self.note_ifs("IFS", prefix["IFS"])  # `env IFS=: cmd`
        if (base == "read" and "IFS" in words) or (base == "printf" and "-v" in words and "IFS" in words):
            self.uncertain.append("ifs-changed")  # `read IFS <<< :`, `printf -v IFS :`
        if base in ("read", "mapfile", "readarray"):
            from .shellchecks import is_cred_path, is_environ_path  # local import: the checks depend on this module

            if any(r.op == "<" and r.target is not None and (is_cred_path(r.target.text) or is_environ_path(r.target.text))
                   for r in redirs):
                self.uncertain.append("secret-file-read-into-variable")  # `read k < ~/.ssh/id_rsa; echo "$k"`
        if self.builtin(base, args, scope, node, redirs):
            return
        cmd = Cmd(base, args, dict(prefix), redirs, wrappers=tuple(wrappers), via_xargs=via_xargs)
        self.record(cmd, scope, node)
        if self._wrap_cwd is not None:
            cmd.cwd = self._chdir_target(self._wrap_cwd, scope)
            self._wrap_cwd = None
        self.nested(cmd, scope)

    def find_exec(self, args: list[Word], scope: Scope, node: Node) -> None:
        """`find ... -exec CMD ARGS ;` (or `+`) runs CMD: read it as a command of its own. Its `{}` stands for
        what find found: when find starts in a credential directory, or looks for a credential file by name, `{}` is
        read as that path."""
        from .shellchecks import is_cred_path  # local import: the checks depend on this module

        stand_in: Word | None = None
        starts: list[Word] = []
        for a in args:
            if a.text.startswith(("-", "(", "!")):
                break
            starts.append(a)
        for w in starts:
            if is_cred_path(w.text):
                stand_in = w
        names = [args[k + 1].text for k, a in enumerate(args[:-1])
                 if a.text in ("-name", "-iname") and (k == 0 or args[k - 1].text not in ("!", "-not"))]
        for name in names:
            if stand_in is None and not (name.startswith(".") and any(ch in name for ch in "*?[")) and is_cred_path(
                DYN + "/" + name
            ):
                stand_in = Word(DYN + "/" + name, False, False, True)
        if stand_in is None:
            # something under the directory find starts in
            start = starts[0].text if starts else "."
            stand_in = Word(DYN if DYN in start else start.rstrip("/") + "/" + DYN)
        i = 0
        while i < len(args):
            if args[i].text in ("-exec", "-execdir", "-ok", "-okdir"):
                j = i + 1
                while j < len(args) and args[j].text not in (";", "+"):
                    j += 1
                command = args[i + 1 : j]
                if stand_in is not None:
                    command = [stand_in if c.text == "{}" else c for c in command]
                if command and command[0].text != "{}":
                    self.dispatch(command[0], command[1:], {}, [], scope, node)
                i = j
            i += 1

    def _chdir_target(self, word: Word, scope: Scope) -> str | None:
        """The directory `env -C` or `sudo -D` runs a command in; None when it is not known."""
        if not word.literal:
            return None
        path = expand_tilde(word.text, scope.env.home)
        if path.startswith("/"):
            return posixpath.normpath(path)
        if scope.env.cwd is not None:
            return posixpath.normpath(posixpath.join(scope.env.cwd, path))
        return None

    def record(self, cmd: Cmd, scope: Scope, node: Node) -> None:
        cmd.cwd = scope.env.cwd
        if scope.pipe:
            cmd.pipe_id, cmd.pipe_idx, cmd.pipe_len = scope.pipe
        cmd.captured = scope.captured
        cmd.pipefail = scope.env.pipefail
        cmd.errexit = scope.env.errexit
        cmd.stmt_id = self._stmt
        cmd.text = text_of(node, scope.src)[:300]
        cmd.env = scope.env
        self.cmds.append(cmd)

    # ------------------------------------------------------------------ wrappers and builtins
    @staticmethod
    def short_option_value(t: str, letter: str, args: list[Word], i: int, value_flags: set[str]) -> Word | None:
        """The value of the short option `letter` in the bundle `t` (`-C/dir`, `-iC`, `-C`), attached or the next word."""
        if t.startswith("--") or len(t) < 2:
            return None
        body = t[1:]
        for k, ch in enumerate(body):
            if "-" + ch in value_flags:
                if ch != letter:
                    return None  # another option took the rest of the bundle as its value
                attached = body[k + 1 :]
                if attached:
                    return Word(attached)
                return args[i + 1] if i + 1 < len(args) else None
        return None

    def unwrap(self, base: str, args: list[Word], prefix: dict[str, Word]) -> list[Word] | None:
        flags_with_value = _WRAPPER_VALUE_FLAGS[base]
        i = 0
        positional = _PASS_THROUGH_ARG_COUNT.get(base, 0)
        while i < len(args):
            a = args[i]
            if a.dynamic and a.startswith_dynamic():
                break
            t = a.text
            if base in ("env", "sudo", "doas") and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
                prefix[t.split("=", 1)[0]] = Word(t.split("=", 1)[1], a.secret)
                i += 1
                continue
            if t == "--":
                i += 1
                break
            if base == "env" and t == "-":
                i += 1  # a lone `-` is `-i`
                continue
            if t.startswith("-") and len(t) > 1:
                if base == "command" and t in ("-v", "-V"):
                    return []  # a query, not an execution
                if base in ("env", "sudo"):
                    # `env -C DIR` and `sudo -D DIR` (also `-C/dir`, `-iC DIR`, `--chdir`) run the command in another directory
                    value = self.short_option_value(t, "C" if base == "env" else "D", args, i, flags_with_value)
                    if value is not None:
                        self._wrap_cwd = value
                    elif t == "--chdir" and i + 1 < len(args):
                        self._wrap_cwd = args[i + 1]
                    elif t.startswith("--chdir="):
                        self._wrap_cwd = Word(t.split("=", 1)[1])
                if base == "env" and (t == "-S" or t == "--split-string" or t.startswith("--split-string=")):
                    self.uncertain.append("env-split-string")  # the string is split into a command the walker does not read
                    self._split_string = True
                i += 2 if consumes_next(t, flags_with_value) else 1
                continue
            if base == "nice" and re.fullmatch(r"\d+", t):
                i += 1
                continue
            break
        while positional and i < len(args):
            i += 1
            positional -= 1
        rest = args[i:]
        while base == "time" and rest and rest[0].text == "!":
            rest = rest[1:]  # `time ! cmd` times the negated command, and a second `!` negates it again
        if base == "time" and rest and rest[0].text in _TIME_COMPOUND:
            self.uncertain.append("time-compound-command")  # `time { ...; }`, `time if ...`: the walker does not read it as a command
            return []
        return rest

    def unwrap_xargs(self, args: list[Word]) -> list[Word] | None:
        # `-i` and `-l` take their value attached (`-iX`), so they do not consume the next word.
        value_flags = {"-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "--max-args", "--max-procs", "--max-chars",
                       "--max-lines", "--delimiter", "--arg-file", "--eof"}
        i = 0
        while i < len(args):
            t = args[i].text
            if t == "--":
                i += 1
                break
            if t.startswith("-") and len(t) > 1:
                i += 2 if consumes_next(t, value_flags) else 1
                continue
            break
        return args[i:]

    def builtin(self, base: str, args: list[Word], scope: Scope, node: Node, redirs: list[Redirect]) -> bool:
        env = scope.env
        texts = [a.text for a in args]
        if base == "cd":
            self.record(Cmd("cd", args, {}, redirs), scope, node)
            rest = list(args)
            while rest and rest[0].literal and (re.fullmatch(r"-[LPe@]+", rest[0].text) or rest[0].text == "--"):
                if rest.pop(0).text == "--":
                    break
            target = None  # None: the guard does not know where the shell is now
            if not rest:
                target = env.home
            elif rest[0].text == "-":
                target = env.oldpwd
            elif rest[0].literal:
                path = expand_tilde(rest[0].text, env.home)
                if path.startswith("/"):
                    target = posixpath.normpath(path)
                elif env.cwd is not None:
                    target = posixpath.normpath(posixpath.join(env.cwd, path))
            env.oldpwd = env.cwd
            env.cwd = target
            return True
        if base in ("pushd", "popd"):
            env.oldpwd = env.cwd
            env.cwd = None
            return True
        if base == "alias":
            for t in texts:
                if "=" in t:
                    k, v = t.split("=", 1)
                    env.aliases[k] = v
            return True
        if base == "unalias":
            for t in texts:
                env.aliases.pop(t, None)
            return True
        if base == "set":
            if not args:
                self.record(Cmd("set", [], {}, redirs), scope, node)
                return True
            if "--" in texts:
                env.positional = args[texts.index("--") + 1 :]  # `set -- a b` sets "$@"
            self._set_flags(texts, env)
            return True
        if base == "shift":
            if env.positional is not None and env.positional:
                count = int(texts[0]) if texts and texts[0].isdigit() else 1
                env.positional = env.positional[count:]
            return True
        if base == "trap":
            handler = [a for a in args if not a.text.startswith("-")][:1]
            if handler and handler[0].text not in ("", "-"):
                if handler[0].dynamic:
                    self.uncertain.append("trap-dynamic")
                else:
                    self.nested_text(handler[0].text, scope)  # the handler runs later, so read it as if it runs
            return True
        if base in ("shopt", "true", "false", ":", "exit", "return", "break", "continue", "wait", "hash",
                    "umask", "ulimit", "type", "test", "[", "[[", "local", "getopts", "sleep", "read"):
            if base == "read":
                for t in texts:
                    if re.fullmatch(r"[A-Za-z_]\w*", t):
                        env.vars[t] = Word(DYN, secret=is_secret_name(t))
            if base in ("exit", "true", "false", ":", "test", "[", "[[", "sleep", "wait", "type"):
                self.record(Cmd(base, args, {}, redirs), scope, node)
            return True
        if base == "eval":
            # With no arguments eval runs nothing, so reading an empty script is correct.
            if all(a.literal for a in args):
                self.nested_text(" ".join(texts), scope)
            else:
                self.uncertain.append("eval-dynamic")
            return True
        if base in ("source", "."):
            body = next((r.body for r in redirs if r.op in ("<<", "<<<") and r.body), None)
            if args and args[0].text in ("/dev/stdin", "-", "/dev/fd/0") and body is not None:
                self.nested_text(body, scope)  # `source /dev/stdin <<< '...'` runs the here-string
            elif args and (args[0].dynamic or args[0].text.startswith(("/dev/fd/", "/dev/stdin", "/proc/self/fd/"))):
                # `source <(...)` runs text the guard has not read.
                self.uncertain.append("source-dynamic")
            self.record(Cmd(base, args, {}, redirs), scope, node)
            return True
        return False

    def _set_flags(self, texts: list[str], env: Env) -> None:
        i = 0
        while i < len(texts):
            t = texts[i]
            on = t.startswith("-")
            if (t.startswith("-") or t.startswith("+")) and len(t) > 1 and not t.startswith("--"):
                for ch in t[1:]:
                    if ch == "e":
                        env.errexit = on
                    elif ch == "o" and i + 1 < len(texts):
                        opt = texts[i + 1]
                        if opt == "pipefail":
                            env.pipefail = on
                        elif opt == "errexit":
                            env.errexit = on
                        i += 1
            i += 1

    def call_function(self, name: str, args: list[Word], scope: Scope) -> None:
        self.tick()
        body, src = scope.env.funcs[name]
        # A function body runs in the calling shell: a `cd` or an assignment inside it is still there afterwards.
        # Only the positional parameters are the function's own.
        env = scope.env
        saved = {k: env.vars.get(k) for k in [*(str(i) for i in range(1, len(args) + 1)), "@", "*", "#"]}
        saved_positional = env.positional
        env.depth += 1
        for i, a in enumerate(args, 1):
            env.vars[str(i)] = a
        joined = join_words([Word(a.text + " ", a.secret) for a in args]) if args else Word("")
        env.vars["@"] = joined
        env.vars["*"] = joined
        env.vars["#"] = Word(str(len(args)))
        env.positional = list(args)
        try:
            self.statements(body, scope.child(src=src, env=env))
        finally:
            env.depth -= 1
            env.positional = saved_positional
            for k, v in saved.items():
                if v is None:
                    env.vars.pop(k, None)
                else:
                    env.vars[k] = v

    def nested(self, cmd: Cmd, scope: Scope) -> None:
        """Read the script a nested shell is given."""
        if cmd.name not in SHELLS:
            return
        if cmd.via_xargs and any("{}" in a.text for a in cmd.args):
            self.uncertain.append("xargs-shell-script")  # the script holds the replacement string, so it is not yet text
        opts = shell_options([a.text for a in cmd.args])
        # The words after the options, as Words: the first is the script with -c, the rest are $0, $1, ...
        rest = cmd.args[len(cmd.args) - len(opts.rest) :] if opts.rest else []
        if not opts.script_from_c:
            stdin_redirects = [r for r in cmd.redirects if r.op in ("<", "<<", "<<<") and r.fd in ("", "0")]
            if len(stdin_redirects) > 1:
                self.uncertain.append("several-stdin-redirects")  # the shell reads the last one; the walker would read the first
                return
            body = next((r.body for r in cmd.redirects if r.op in ("<<", "<<<") and r.body), None)
            from_stdin = [a for a in rest if a.text in ("-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0")]
            if body is not None and (not rest or opts.stdin_flag or from_stdin):
                env = scope.env.copy()
                env.pipefail, env.errexit = env.pipefail or opts.pipefail, env.errexit or opts.errexit
                self.nested_text(body, scope.child(env=env))
                return
            if any(r.op == "<<<" and r.body is None for r in cmd.redirects) and (not rest or opts.stdin_flag or from_stdin):
                self.uncertain.append("shell-script-from-substitution")  # `bash <<< "$(...)"`: the text is not known
                return
            if any(a.text.startswith("/dev/fd/") for a in cmd.args) or from_stdin or any(
                r.op == "<" and r.target is not None and r.target.text.startswith("/dev/fd/") for r in cmd.redirects
            ):
                # `bash <(...)`, `bash < <(...)`, `bash /dev/stdin`: a script the walker has not read
                self.uncertain.append("shell-script-from-substitution")
            return
        if not rest:
            return
        script = rest[0]
        if script.dynamic:
            self.uncertain.append("shell-c-dynamic")
            return
        env = scope.env.copy()
        env.pipefail = env.pipefail or opts.pipefail
        env.errexit = env.errexit or opts.errexit
        # The arguments after the script (`sh -c 'script' name a b`) are its $0, $1, ...; they are not bound here,
        # so a script that uses them reports its targets as unknown.
        first_inner = len(self.cmds)
        self.nested_text(script.text, scope.child(env=env))
        if any(r.op in ("<", "<<", "<<<") and r.fd in ("", "0") for r in cmd.redirects) and (
                any(inner.name in SHELLS for inner in self.cmds[first_inner:])
                or re.search(r"(?:^|[\s;&|(])(?:bash|sh|dash|zsh|ksh)(?:\s|$)", script.text)):  # a shell after a command the walker does not unwrap (`busybox sh`)
            self.uncertain.append("nested-shell-reads-stdin")  # the inner shell reads the here-string given to the outer one

    # ------------------------------------------------------------------ words
    def resolve_one(self, node: Node | None, scope: Scope) -> Word:
        """The node as a single word: what an assignment or a redirect target holds."""
        words = self.resolve(node, scope)
        if len(words) == 1:
            return words[0]
        return join_words([Word(w.text + " ", w.secret, w.glob, w.credfile) for w in words])

    def resolve(self, node: Node | None, scope: Scope) -> list[Word]:
        """The words a node expands to. An unquoted variable is not split on white space (a known limit)."""
        self.tick()
        words = self._resolve(node, scope)
        for w in words:
            self.cap(w)
        return words

    def _resolve(self, node: Node | None, scope: Scope) -> list[Word]:
        if node is None:
            return [Word("")]
        t = node.type
        src = scope.src
        env = scope.env
        if t in ("string", "simple_expansion", "expansion"):
            raw = text_of(node, src).strip()
            if env.positional is not None and _FORWARD_ALL.fullmatch(raw):
                if raw in ('"$*"', '"${*}"'):
                    # "$*" is one word: the parameters joined by a space
                    if not env.positional:
                        return [Word("")]
                    first, *others = env.positional
                    joined = first
                    for w in others:
                        joined = join_words([joined, Word(" "), w])
                    return [Word(joined.text, joined.secret, False, joined.credfile)]
                return [Word(w.text, w.secret, w.glob, w.credfile) for w in env.positional]
            m = _ARRAY_ALL.fullmatch(raw)
            if m and m.group(1) in env.arrays:
                return list(env.arrays[m.group(1)])
        if t in ("word", "number", "variable_name", "special_variable_name", "test_operator"):
            raw = text_of(node, src)
            if t == "word":
                return [self.plain_word(raw)]
            return [Word(_unescape_unquoted(raw), False, any(ch in raw for ch in "*?[") and "\\" not in raw)]
        if t == "raw_string":
            return [Word(text_of(node, src)[1:-1])]
        if t == "ansi_c_string":
            body = text_of(node, src)[2:-1]
            try:
                return [Word(decode_ansi_c(body))]
            except UndecodedEscape:
                self.uncertain.append(UNDECODED_ESCAPE)
                return [Word(body)]
        if t == "string" or t == "translated_string":
            return [self.dquoted(node, scope)]
        if t in ("simple_expansion", "expansion"):
            return [self.expansion(node, scope)]
        if t == "command_substitution":
            return [self.substitution(node, scope)]
        if t == "process_substitution":
            inner = self.substitution(node, scope)
            return [Word("/dev/fd/63", inner.secret, False, inner.credfile)]
        if t == "arithmetic_expansion":
            self.subs_in(node, scope)  # $(( $(cmd) + 1 )) runs cmd
            return [Word(DYN)]
        if t == "brace_expression":
            return self.brace(node, scope)
        if t == "concatenation":
            return self.concatenation(node, scope)
        if t == "array":
            return [Word(DYN)]
        # Unknown node: treat as unknown text.
        return [Word(DYN)]

    def concatenation(self, node: Node, scope: Scope) -> list[Word]:
        options: list[list[Word]] = [[]]
        kids = [k for k in node.children if k.is_named]
        i = 0
        while i < len(kids):
            kid = kids[i]
            if kid.type == "word" and text_of(kid, scope.src) == "{":
                close = next((j for j in range(i + 1, len(kids))
                              if kids[j].type == "word" and text_of(kids[j], scope.src) == "}"), None)
                if close is not None:
                    words = self.brace_list(kids[i + 1 : close], scope, at_start=all(not o for o in options))
                    if words is not None:
                        if len(options) * len(words) > MAX_BRACE:
                            words = [Word(DYN)]
                        options = [o + [w] for o in options for w in words]
                        i = close + 1
                        continue
            words = self.resolve(kid, scope)
            i += 1
            if not words:
                continue
            if len(options) * len(words) > MAX_BRACE:
                words = [Word(DYN)]
            options = [o + [w] for o in options for w in words]
        return [join_words(o) for o in options] or [Word("")]

    def brace_list(self, inner: list[Node], scope: Scope, at_start: bool) -> list[Word] | None:
        """The words of `{a,b}` (the grammar gives the braces and the text between them as separate words).
        None when it is not a comma list (a literal `{}` or `{x}`); a list the walker cannot expand is unknown
        and recorded as uncertain."""
        src = scope.src
        if not inner:
            return None
        raw = "".join(text_of(n, src) for n in inner)
        if "," not in raw:
            return None
        if len(inner) == 1 and inner[0].type == "word" and "{" not in raw and "}" not in raw:
            parts = raw.split(",")
            if len(parts) <= MAX_BRACE:
                return [self.plain_word(p, at_start) for p in parts]
        self.uncertain.append("brace-list")
        return [Word(DYN)]

    def plain_word(self, raw: str, at_start: bool = True) -> Word:
        """An unquoted literal word: backslashes removed, `~` expanded at the start, `~name` unknown."""
        glob = any(ch in raw for ch in "*?[") and "\\" not in raw
        text = _unescape_unquoted(raw)
        if at_start and (text == "~" or text.startswith("~/")):
            text = self.home + text[1:]
        elif at_start and text.startswith("~"):
            rest = text.split("/", 1)
            text = DYN + ("/" + rest[1] if len(rest) > 1 else "")  # ~name/...: the home is unknown, the tail is kept
        return Word(text, False, glob)

    def brace(self, node: Node, scope: Scope) -> list[Word]:
        text = text_of(node, scope.src)
        inner = text[1:-1]
        m = re.fullmatch(r"(-?\d+)\.\.(-?\d+)", inner)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            step = 1 if b >= a else -1
            if abs(b - a) < MAX_BRACE:
                return [Word(str(x)) for x in range(a, b + step, step)]
            return [Word(DYN)]
        if "," in inner and "{" not in inner:
            return [Word(_unescape_unquoted(p)) for p in inner.split(",")]
        return [Word(DYN)]

    def dquoted(self, node: Node, scope: Scope) -> Word:
        src = scope.src
        pos = node.start_byte + (2 if node.type == "translated_string" else 1)
        end = node.end_byte - 1
        parts: list[Word] = []
        for kid in node.children:
            if kid.type in ('"', "$"):
                continue
            if kid.start_byte > pos:
                gap = src[pos : kid.start_byte].decode("utf-8", errors="surrogateescape")
                parts.append(Word(_unescape_dquoted(gap)))
            if kid.type == "string_content":
                parts.append(Word(_unescape_dquoted(text_of(kid, src))))
            else:
                # Expansion nodes in a string can include the whitespace before them.
                raw = text_of(kid, src)
                lead = raw[: len(raw) - len(raw.lstrip())]
                if lead:
                    parts.append(Word(lead))
                parts.append(self.resolve_one(kid, scope) if kid.is_named else Word(""))
            pos = max(pos, kid.end_byte)
        if pos < end:
            parts.append(Word(_unescape_dquoted(src[pos:end].decode("utf-8", errors="surrogateescape"))))
        word = join_words(parts)
        return Word(word.text, word.secret, False, word.credfile)

    def expansion(self, node: Node, scope: Scope) -> Word:
        word = self._expansion(node, scope)
        if node.type == "expansion":
            # `${x:-$(cmd)}` and `${x/$(cmd)/}` run the substitution.
            if self.subs_in(node, scope) and not word.secret:
                return Word(word.text, True, word.glob, word.credfile)
        return word

    def _expansion(self, node: Node, scope: Scope) -> Word:
        raw = text_of(node, scope.src).strip()
        env = scope.env
        if node.type == "simple_expansion":
            name = raw[1:]
            return self.lookup(name, env, leaking=True)
        inner = raw[2:-1] if raw.startswith("${") and raw.endswith("}") else raw
        if inner.startswith("#") and len(inner) > 1:
            return Word(DYN)  # length
        if inner.startswith("!"):
            return Word(DYN)
        m = _EXP_NAME.match(inner)
        if not m:
            return Word(DYN, secret=False)
        name, sub, rest = m.group("name"), m.group("sub"), m.group("rest")
        if not rest:
            return self.lookup(name, env, leaking=True, indexed=bool(sub))
        if rest.startswith((":+", "+")):
            return Word(DYN)  # tests whether it is set
        if rest.startswith((":?", "?")):
            return Word(DYN)
        if rest.startswith((":-", "-", ":=", "=")):
            known = env.vars.get(name)
            if known is not None and known.literal and known.text:
                return known
            if name in TEMP_VARS and known is None:
                return Word("/tmp")
            return Word(DYN, secret=is_secret_name(name) or bool(known and known.secret))
        # substring, trim, replace, case change: transforms of the value
        return Word(DYN, secret=is_secret_name(name) or bool(env.vars.get(name) and env.vars[name].secret))

    def lookup(self, name: str, env: Env, leaking: bool, indexed: bool = False) -> Word:
        if name in env.vars and not indexed:
            return env.vars[name]
        if name == "HOME":
            return Word(env.home)
        if name == "PWD":
            return Word(env.cwd) if env.cwd else Word(DYN)
        if name == "OLDPWD":
            return Word(env.oldpwd) if env.oldpwd else Word(DYN)
        if name in TEMP_VARS:
            return Word("/tmp")
        if name in ("@", "*", "?", "$", "!", "#", "-", "0") or name.isdigit():
            return Word(DYN)
        return Word(DYN, secret=is_secret_name(name))

    def substitution(self, node: Node, scope: Scope) -> Word:
        before = len(self.cmds)
        env = scope.env.copy()
        inner_scope = scope.child(env=env, captured=True, pipe=None, outer_redirects=[])
        direct = [k for k in node.children if k.type == "file_redirect"]
        if direct and not [k for k in node.children if k.is_named and k.type != "file_redirect"]:
            # `$(< file)` is `$(cat file)`
            redirs = [r for k in direct for r in self.redirect(k, inner_scope)]
            self.record(Cmd("cat", [], {}, redirs), inner_scope, node)
        self.statements(node, inner_scope)
        new = self.cmds[before:]
        # `$(mktemp -d)` is a fresh directory the command made itself, in the temp directory unless it says otherwise.
        if len(new) == 1 and new[0].name == "mktemp":
            return Word(self._mktemp_path(new[0], scope))
        if len(new) == 1 and new[0].name == "pwd" and scope.env.cwd:
            return Word(scope.env.cwd)
        from .shellchecks import is_env_dump, is_secret_source  # local import: the checks depend on this module

        secret = any(a.secret for c in new for a in c.args) or any(is_secret_source(c) for c in new)
        credfile = any(a.credfile for c in new for a in c.args) or any(
            is_secret_source(c) and not is_env_dump(c) and c.name != "printenv" for c in new
        )
        return Word(DYN, secret=secret, credfile=credfile)

    def _mktemp_path(self, cmd: Cmd, scope: Scope) -> str:
        """Where `mktemp` puts its result: /tmp by default, the directory of -p, --tmpdir=DIR or a template path,
        or the working directory for a template with no directory part."""
        texts = [a.text for a in cmd.args]
        directory = "/tmp"
        skip_next = False
        for i, t in enumerate(texts):
            if skip_next:
                skip_next = False
                continue
            if t in ("-p", "--tmpdir") and i + 1 < len(texts) and not texts[i + 1].startswith("-"):
                directory = texts[i + 1]
                skip_next = True
            elif t.startswith("--tmpdir="):
                directory = t.split("=", 1)[1]
            elif t.startswith("-p") and len(t) > 2:
                directory = t[2:]
            elif not t.startswith("-") and "/" in t:
                directory = posixpath.dirname(t) or "/"
            elif not t.startswith("-") and "-t" not in texts and not any(x.startswith("-p") for x in texts):
                directory = scope.env.cwd or DYN  # a bare template is made in the working directory
        if DYN in directory:
            return DYN
        return posixpath.join(directory, f"mktemp.{next(self._tmp)}")

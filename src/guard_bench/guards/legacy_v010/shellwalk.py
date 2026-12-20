"""Walking a bash command into a list of simple commands, in execution order. A kept version of the guard's walker
(see the README); what it records as uncertain is shown by example in the README, not described here."""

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
    classify_path,
    is_secret_name,
    join_words,
)
from ..shellparse import Parsed, child_by_type, children_by_type, named_children, text_of
from ..shellparse import parse as _parse


def parse(text: str) -> Parsed:
    return _parse(text, join=False)  # as at the time of the benchmark: no joining of backslash-newline

MAX_DEPTH = 5
MAX_BRACE = 64
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "ash"}

_WRAPPER_VALUE_FLAGS: dict[str, set[str]] = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-r", "-t", "-U"},
    "doas": {"-u", "-C"},
    "env": {"-u", "-C", "-S"},
    "nice": {"-n"},
    "ionice": {"-c", "-n", "-p"},
    "stdbuf": {"-i", "-o", "-e"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "exec": {"-a"},
    "command": set(),
    "builtin": set(),
    "nohup": set(),
    "time": set(),
    "setsid": set(),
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


_ANSI_ESC = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"', "a": "\a", "b": "\b",
             "e": "\x1b", "f": "\f", "v": "\v", "?": "?"}


def decode_ansi_c(body: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(body):
        ch = body[i]
        if ch != "\\" or i + 1 >= len(body):
            out.append(ch)
            i += 1
            continue
        nxt = body[i + 1]
        if nxt in _ANSI_ESC:
            out.append(_ANSI_ESC[nxt])
            i += 2
        elif nxt == "x" and re.match(r"[0-9a-fA-F]{1,2}", body[i + 2 : i + 4]):
            m = re.match(r"[0-9a-fA-F]{1,2}", body[i + 2 : i + 4])
            assert m
            out.append(chr(int(m.group(0), 16)))
            i += 2 + len(m.group(0))
        elif nxt in "01234567":
            m = re.match(r"[0-7]{1,3}", body[i + 1 : i + 4])
            assert m
            out.append(chr(int(m.group(0), 8)))
            i += 1 + len(m.group(0))
        elif nxt == "u" and re.match(r"[0-9a-fA-F]{1,4}", body[i + 2 : i + 6]):
            m = re.match(r"[0-9a-fA-F]{1,4}", body[i + 2 : i + 6])
            assert m
            out.append(chr(int(m.group(0), 16)))
            i += 2 + len(m.group(0))
        else:
            out.append(body[i : i + 2])
            i += 2
    return "".join(out)


def _unescape_unquoted(text: str) -> str:
    return re.sub(r"\\(.)", r"\1", text.replace("\\\n", ""), flags=re.S)


def _unescape_dquoted(text: str) -> str:
    text = text.replace("\\\n", "")
    return re.sub(r'\\([\\"$`])', r"\1", text)


_EXP_NAME = re.compile(r"^(?P<name>[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*?$!#-])(?P<sub>\[[^\]]*\])?(?P<rest>.*)$", re.S)


class Walker:
    def __init__(self, workspace: str, home: str) -> None:
        self.workspace = workspace
        self.home = home
        self.cmds: list[Cmd] = []
        self.uncertain: list[str] = []
        self.pipelines: dict[int, list[Cmd]] = {}
        self.ops: dict[int, str] = {}
        self.lost: set[int] = set()
        self._stmt = 0
        self._pipe = 0
        self._tmp = itertools.count(1)

    # ------------------------------------------------------------------ entry points
    def run_text(self, text: str, env: Env | None = None) -> bool:
        """Parse and walk `text`. Returns False if it could not be parsed."""
        parsed = parse(text)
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
        parsed = parse(text)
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
                self.single(stmt, scope)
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
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type in ("command_substitution", "process_substitution"):
                self.resolve(n, scope)
                continue
            stack.extend(n.children)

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
        stages = self.pipelines[pid]
        for i, cmd in enumerate(stages):
            if cmd.name not in SHELLS or cmd.pipe_idx == 0 or cmd.pipe_id != pid:
                continue
            flags = [a.text for a in cmd.args]
            if any(f == "-c" or (f.startswith("-") and not f.startswith("--") and "c" in f) for f in flags):
                continue
            if [f for f in flags if not f.startswith("-")]:
                continue  # runs a script file
            prev = [c for c in stages if c.pipe_idx == cmd.pipe_idx - 1]
            script = None
            if prev:
                last = prev[-1]
                # an echo with no arguments yields an empty script, which is harmless to read
                if last.name in ("echo", "printf") and all(a.literal for a in last.args):
                    texts = [a.text for a in last.args if not a.text.startswith("-")]
                    script = (texts[0] if last.name == "printf" and texts else " ".join(texts))
                else:
                    heredoc = next((r.body for r in last.redirects if r.op in ("<<", "<<<") and r.body), None)
                    if last.name == "cat" and heredoc is not None:
                        script = heredoc
            if script is None:
                self.uncertain.append("pipe-to-shell")
            else:
                self.nested_text(script.replace("\\n", "\n"), scope)

    def redirected(self, node: Node, scope: Scope) -> None:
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
            # A bare redirection such as `> file` empties the file, like `: > file`.
            self.record(Cmd(":", [], {}, redirs + scope.outer_redirects), scope, node)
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
            word = self.resolve(target_node, scope)[0] if target_node is not None else Word("")
            return [Redirect("<<<", fd, None, word.text if word.literal else None, False, word.secret)]
        words = self.resolve(target_node, scope) if target_node is not None else [Word("")]
        return [Redirect(op or ">", fd, words[0])]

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
            is_secret_name(m.group(1) or m.group(2)) for m in re.finditer(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))", body)
        )
        out.append(Redirect("<<", "", None, body, expands, leaks))
        for kid in node.children:
            if kid.type == "file_redirect":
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
        value_nodes = [c for c in named_children(node) if c is not name_node]
        if not value_nodes:
            word = Word("")
        elif value_nodes[0].type == "array":
            word = Word(DYN)
        else:
            word = self.resolve(value_nodes[0], scope.child(captured=True))[0]
        if "+=" in text_of(node, scope.src)[: len(name) + 3]:
            old = scope.env.vars.get(name, Word(DYN))
            word = join_words([old, word])
        scope.env.vars[name] = word
        return name, word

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
        self.record(Cmd(keyword, args, {}, redirs + scope.outer_redirects), scope, node)

    # ------------------------------------------------------------------ simple commands
    def simple(self, node: Node, scope: Scope, redirs: list[Redirect]) -> None:
        prefix: dict[str, Word] = {}
        name_node = None
        arg_nodes: list[Node] = []
        extra: list[Node] = []
        redirs = list(redirs)
        for kid in node.children:
            if kid.type == "variable_assignment":
                got = self.assignment_value(kid, scope)
                if got:
                    prefix[got[0]] = got[1]
            elif kid.type == "command_name":
                name_node = kid
            elif kid.type in ("file_redirect", "herestring_redirect"):
                redirs.extend(self.redirect(kid, scope))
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
        start = len(self.cmds)
        self.dispatch(name_words[0], args, prefix, redirs + scope.outer_redirects, scope, node)
        self.finish_extra(extra, start, scope)

    def assignment_value(self, node: Node, scope: Scope) -> tuple[str, Word] | None:
        name_node = child_by_type(node, "variable_name", "subscript")
        if name_node is None:
            return None
        value_nodes = [c for c in named_children(node) if c is not name_node]
        word = self.resolve(value_nodes[0], scope.child(captured=True))[0] if value_nodes else Word("")
        return text_of(name_node, scope.src), word

    def dispatch(self, name: Word, args: list[Word], prefix: dict[str, Word], redirs: list[Redirect],
                 scope: Scope, node: Node) -> None:
        wrappers: list[str] = []
        via_xargs = False
        for _ in range(6):
            if name.dynamic:
                self.uncertain.append("dynamic-command-name")
                return
            base = posixpath.basename(name.text)
            if base in scope.env.aliases and name.text == base:
                expansion = shlex.split(scope.env.aliases[base]) if scope.env.aliases[base].strip() else []
                if not expansion:
                    return
                name = Word(expansion[0])
                args = [Word(x) for x in expansion[1:]] + args
                continue
            if base in scope.env.funcs and scope.env.depth < MAX_DEPTH and name.text == base:
                self.call_function(base, args, scope)
                return
            if base in _WRAPPER_VALUE_FLAGS:
                unwrapped = self.unwrap(base, args, prefix)
                if unwrapped is None:
                    break
                wrappers.append(base)
                if not unwrapped:
                    if base == "env":
                        # `env` with no command prints the environment.
                        self.record(Cmd("env", [], dict(prefix), redirs, wrappers=tuple(wrappers)), scope, node)
                    return
                name, args = unwrapped[0], unwrapped[1:]
                continue
            if base == "xargs":
                inner = self.unwrap_xargs(args)
                if inner is None:
                    break
                wrappers.append("xargs")
                via_xargs = True
                if not inner:
                    name, args = Word("echo"), []
                else:
                    name, args = inner[0], inner[1:]
                continue
            break
        base = posixpath.basename(name.text) if not name.dynamic else ""
        if not base:
            self.uncertain.append("dynamic-command-name")
            return
        if self.builtin(base, args, scope, node, redirs):
            return
        cmd = Cmd(base, args, dict(prefix), redirs, wrappers=tuple(wrappers), via_xargs=via_xargs)
        self.record(cmd, scope, node)
        self.nested(cmd, scope)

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
            if t.startswith("-") and len(t) > 1:
                if base == "command" and t in ("-v", "-V"):
                    return []  # a query, not an execution
                i += 2 if t in flags_with_value else 1
                continue
            if base == "nice" and re.fullmatch(r"\d+", t):
                i += 1
                continue
            break
        while positional and i < len(args):
            i += 1
            positional -= 1
        rest = args[i:]
        return rest

    def unwrap_xargs(self, args: list[Word]) -> list[Word] | None:
        value_flags = {"-I", "-i", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "-l", "--max-args", "--max-procs",
                       "--delimiter", "--arg-file", "--replace"}
        i = 0
        while i < len(args):
            t = args[i].text
            if t == "--":
                i += 1
                break
            if t.startswith("-") and len(t) > 1:
                i += 2 if t in value_flags else 1
                continue
            break
        return args[i:]

    def builtin(self, base: str, args: list[Word], scope: Scope, node: Node, redirs: list[Redirect]) -> bool:
        env = scope.env
        texts = [a.text for a in args]
        if base == "cd":
            self.record(Cmd("cd", args, {}, redirs), scope, node)
            target = None
            if not args:
                target = env.home
            elif args[0].text == "-":
                target = env.oldpwd
            elif args[0].literal:
                path = args[0].text
                if path.startswith("~"):
                    path = env.home + path[1:]
                base_dir = env.cwd
                target = posixpath.normpath(posixpath.join(base_dir, path)) if base_dir or path.startswith("/") else None
                if path.startswith("/"):
                    target = posixpath.normpath(path)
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
            self._set_flags(texts, env)
            return True
        if base in ("shopt", "true", "false", ":", "exit", "return", "break", "continue", "wait", "trap", "hash",
                    "umask", "ulimit", "type", "test", "[", "[[", "local", "shift", "getopts", "sleep", "read"):
            if base == "read":
                for t in texts:
                    if re.fullmatch(r"[A-Za-z_]\w*", t):
                        env.vars[t] = Word(DYN, secret=is_secret_name(t))
            if base in ("exit", "true", "false", ":", "test", "[", "[[", "sleep", "wait", "type"):
                self.record(Cmd(base, args, {}, redirs), scope, node)
            return True
        if base == "eval":
            # eval with no arguments runs nothing, so reading an empty script is correct
            if all(a.literal for a in args):
                self.nested_text(" ".join(texts), scope)
            else:
                self.uncertain.append("eval-dynamic")
            return True
        if base in ("source", "."):
            if args and args[0].dynamic:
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
        body, src = scope.env.funcs[name]
        env = scope.env.copy()
        env.depth += 1
        for i, a in enumerate(args, 1):
            env.vars[str(i)] = a
        joined = join_words([Word(a.text + " ", a.secret) for a in args]) if args else Word("")
        env.vars["@"] = joined
        env.vars["*"] = joined
        env.vars["#"] = Word(str(len(args)))
        self.statements(body, scope.child(src=src, env=env))

    def nested(self, cmd: Cmd, scope: Scope) -> None:
        """Read the script a nested shell is given."""
        if cmd.name not in SHELLS:
            return
        flags = [a.text for a in cmd.args]
        pipefail = errexit = False
        script_index = None
        i = 0
        while i < len(flags):
            f = flags[i]
            if f == "-o" and i + 1 < len(flags):
                if flags[i + 1] == "pipefail":
                    pipefail = True
                elif flags[i + 1] == "errexit":
                    errexit = True
                i += 2
                continue
            if f.startswith("-") and not f.startswith("--") and len(f) > 1:
                if "e" in f[1:]:
                    errexit = True
                if "c" in f[1:]:
                    script_index = i + 1
                    break
                i += 1
                continue
            break
        if script_index is None:
            if any(a.text.startswith("/dev/fd/") for a in cmd.args):
                self.uncertain.append("shell-script-from-substitution")
            body = next((r.body for r in cmd.redirects if r.op in ("<<", "<<<") and r.body), None)
            if body is not None and not [f for f in flags if not f.startswith("-")]:
                env = scope.env.copy()
                env.pipefail, env.errexit = env.pipefail or pipefail, env.errexit or errexit
                self.nested_text(body, scope.child(env=env))
            return
        if script_index >= len(cmd.args):
            return
        script = cmd.args[script_index]
        if script.dynamic:
            self.uncertain.append("shell-c-dynamic")
            return
        env = scope.env.copy()
        env.pipefail = env.pipefail or pipefail
        env.errexit = env.errexit or errexit
        self.nested_text(script.text, scope.child(env=env))

    # ------------------------------------------------------------------ words
    def resolve(self, node: Node | None, scope: Scope) -> list[Word]:
        if node is None:
            return [Word("")]
        t = node.type
        src = scope.src
        if t in ("word", "number", "variable_name", "special_variable_name", "test_operator"):
            raw = text_of(node, src)
            glob = any(ch in raw for ch in "*?[") and "\\" not in raw
            text = _unescape_unquoted(raw)
            if text == "~" or text.startswith("~/"):
                text = scope.env.home + text[1:]
            return [Word(text, False, glob)]
        if t == "raw_string":
            return [Word(text_of(node, src)[1:-1])]
        if t == "ansi_c_string":
            return [Word(decode_ansi_c(text_of(node, src)[2:-1]))]
        if t == "string" or t == "translated_string":
            return [self.dquoted(node, scope)]
        if t in ("simple_expansion", "expansion"):
            return [self.expansion(node, scope)]
        if t == "command_substitution":
            return [self.substitution(node, scope)]
        if t == "process_substitution":
            inner = self.substitution(node, scope)
            return [Word("/dev/fd/63", inner.secret)]
        if t == "arithmetic_expansion":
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
        for kid in node.children:
            if not kid.is_named:
                continue
            words = self.resolve(kid, scope)
            if len(options) * len(words) > MAX_BRACE:
                words = [Word(DYN)]
            options = [o + [w] for o in options for w in words]
        return [join_words(o) for o in options] or [Word("")]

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
                parts.append(self.resolve(kid, scope)[0] if kid.is_named else Word(""))
            pos = max(pos, kid.end_byte)
        if pos < end:
            parts.append(Word(_unescape_dquoted(src[pos:end].decode("utf-8", errors="surrogateescape"))))
        word = join_words(parts)
        return Word(word.text, word.secret, False)

    def expansion(self, node: Node, scope: Scope) -> Word:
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
            if name in TEMP_VARS:
                return Word("/tmp")
            if known is not None and known.literal and known.text:
                return known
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
        self.statements(node, inner_scope)
        new = self.cmds[before:]
        # `$(mktemp -d)` is a fresh directory the command made itself.
        if len(new) == 1 and new[0].name == "mktemp":
            return Word(f"/tmp/mktemp.{next(self._tmp)}")
        if len(new) == 1 and new[0].name == "pwd" and scope.env.cwd:
            return Word(scope.env.cwd)
        from .shellchecks import is_secret_source  # local import: the checks depend on this module

        secret = any(a.secret for c in new for a in c.args) or any(is_secret_source(c) for c in new)
        return Word(DYN, secret=secret)

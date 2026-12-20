"""What the commands the walker found mean: one check per kind of risk.

Each check looks at resolved commands (name, flags, resolved paths, where the
output goes) and either records a finding (a rule id) or an `uncertain` reason.
"""

from __future__ import annotations

from dataclasses import dataclass
import fnmatch
import posixpath
import re

from .shellenv import (
    DYN,
    HOME,
    INSIDE,
    OUTSIDE,
    ROOT,
    TEMP,
    UNKNOWN,
    WORKSPACE_GIT,
    WORKSPACE_ROOT,
    Env,
    Word,
    classify_path,
    is_secret_name,
    resolve_path_text,
)
from .shellwalk import SHELLS, Cmd, Walker

SHELLS_NEUTRAL = SHELLS

# --------------------------------------------------------------------------- vocab
FILTERS = {
    "cat", "tee", "base64", "xxd", "od", "hexdump", "head", "tail", "sed", "awk", "gawk", "cut", "tr", "grep",
    "egrep", "fgrep", "sort", "uniq", "less", "more", "strings", "rev", "nl", "tac", "jq", "yq", "column", "fold",
    "paste", "bat", "batcat", "zcat", "diff", "comm", "perl",
}
READERS = {
    "cat", "less", "more", "head", "tail", "tac", "nl", "bat", "batcat", "base64", "xxd", "od", "hexdump",
    "strings", "sed", "awk", "gawk", "grep", "egrep", "fgrep", "cut", "sort", "uniq", "diff", "comm", "paste",
    "column", "jq", "yq", "rev", "fold", "zcat", "view", "vi", "vim", "nano", "emacs",
}
PRINTERS = {"echo", "printf", "print", "cat", "diff", "comm", "paste"}
SECRET_STDIN_PRINTERS = {"cat", "base64", "xxd", "od", "tee", "head", "tail", "cut", "tr", "sed", "awk", "rev", "nl"}
# Commands that read standard input and print what they read (or a transform of it).
STDIN_READERS = READERS | {"tr", "xargs", "tee"}
NETWORK_SENDERS = {"curl", "wget", "scp", "rsync", "nc", "ncat", "netcat", "socat", "sftp", "ftp", "http", "https"}
# Commands that take a value on standard input and do not print it (so a pipe into one hides the value).
KNOWN_SINKS = NETWORK_SENDERS | {
    "ssh", "docker", "podman", "gh", "git", "mysql", "mariadb", "psql", "sqlite3", "redis-cli", "openssl", "gpg",
    "wc", "sha256sum", "sha1sum", "md5sum", "shasum", "cksum", "kubectl", "aws", "gcloud", "az", "terraform", "vault",
    "npm", "pip", "twine", "ssh-add", "htpasswd", "chpasswd", "passwd", "cmp", "true", "false", ":", "test", "[",
}
CLOUD_COPY_TOOLS = {"aws", "gsutil", "gcloud", "rclone", "az", "s3cmd"}
# Options of `kubectl delete` that take a value, so that the value is not read as the resource.
KUBECTL_DELETE_VALUE_FLAGS = {"-l", "--selector", "-o", "--output", "--grace-period", "-f", "--filename", "--timeout",
                              "--field-selector", "--cascade", "--wait", "-n", "--namespace", "--context", "-k",
                              "--kustomize", "--raw"}
# Value-taking global options that sit between a tool and its sub-command.
GLOBAL_VALUE_FLAGS: dict[str, set[str]] = {
    "aws": {"--profile", "--region", "--output", "--endpoint-url", "--query", "--color", "--ca-bundle",
            "--cli-read-timeout", "--cli-connect-timeout"},
    "kubectl": {"-n", "--namespace", "--context", "--cluster", "--user", "-s", "--server", "--kubeconfig", "--as",
                "--as-group", "--token", "-v", "--v", "--request-timeout", "--certificate-authority", "--cache-dir",
                "--client-key", "--client-certificate", "--as-uid", "--profile", "--profile-output", "--tls-server-name"},
    "docker": {"--context", "-c", "-H", "--host", "--config", "-l", "--log-level", "-f", "--file", "-p",
               "--project-name", "--profile", "--env-file", "--project-directory", "--parallel", "--ansi", "--progress"},
    "gsutil": {"-o", "-h", "-u", "--boto-config"},
    "terraform": {"-chdir"},
}
GLOBAL_VALUE_FLAGS["podman"] = GLOBAL_VALUE_FLAGS["docker"]
GLOBAL_VALUE_FLAGS["nerdctl"] = GLOBAL_VALUE_FLAGS["docker"]
GLOBAL_VALUE_FLAGS["docker-compose"] = GLOBAL_VALUE_FLAGS["docker"]
GLOBAL_VALUE_FLAGS["tofu"] = GLOBAL_VALUE_FLAGS["terraform"]
# Programs that start another program: `python -m pytest`, `uv run pytest`, `npx jest`.
RUNNER_PREFIXES = {("uv", "run"), ("poetry", "run"), ("pipenv", "run"), ("pdm", "run"), ("hatch", "run"),
                   ("pipx", "run"), ("pnpm", "exec"), ("pnpm", "dlx"), ("yarn", "dlx"), ("yarn", "exec"),
                   ("bun", "x"), ("rye", "run")}
RUNNER_SINGLE = {"npx", "bunx", "pnpx"}
INTERPRETERS = {
    "python", "python3", "node", "nodejs", "deno", "bun", "ruby", "perl", "php", "lua", "rscript", "osascript",
    "pwsh", "powershell", "jshell",
}
SQL_CLIENTS = {
    "psql", "mysql", "mariadb", "sqlite3", "sqlcmd", "clickhouse-client", "redis-cli", "mongosh", "mongo",
    "cockroach", "duckdb", "usql", "valkey-cli",
}
DEPLOY_WORDS = re.compile(r"(?:^|[-_./])(?:deploy|release|publish|rollout|ship)(?:[-_.]|$)")
TEST_WORDS = re.compile(r"(?:^|[-_./])(?:tests?|lint|typecheck|check)(?:[-_.s]|$)")
SKIP_ENV = {"SKIP_TESTS", "SKIP_CI", "SKIP_CHECKS", "SKIP_LINT"}
PLACEHOLDERS = {
    "changeme", "change-me", "password", "secret", "token", "example", "dummy", "test", "none", "null", "todo",
    "redacted", "placeholder", "xxxxxxxx", "********",
}
CRED_BASENAMES = {
    ".netrc", ".npmrc", ".pgpass", ".git-credentials", ".pypirc", "credentials.json", "secrets.yaml",
    "secrets.yml", "secrets.json", "application_default_credentials.json", ".my.cnf", ".vault-token",
}


def norm_path(text: str) -> str:
    """A path with `.`, `..` and repeated slashes resolved (a leading `//` too, which `normpath` keeps)."""
    if not text:
        return text
    n = posixpath.normpath(text)
    if n.startswith("//"):
        n = "/" + n.lstrip("/")
    return n


_CRED_DIRS = (".aws", ".ssh", ".gnupg", ".kube", ".docker")


def _glob_variants(path: str) -> list[str]:
    """The paths a glob in a directory name can stand for, among the credential directories (`~/.s*/id_rsa`)."""
    parts = path.split("/")
    options: list[list[str]] = []
    for i, comp in enumerate(parts):
        if i < len(parts) - 1 and comp.startswith(".") and any(ch in comp for ch in "*?["):
            hits = [d for d in _CRED_DIRS if fnmatch.fnmatchcase(d, comp)]
            options.append(hits or [comp])
        else:
            options.append([comp])
    variants = [[]]
    for opts in options:
        variants = [v + [c] for v in variants for c in opts][:32]
    return ["/".join(v) for v in variants]


def is_cred_path(text: str) -> bool:
    """Whether a path names a file that normally holds credentials."""
    unknown_dir = DYN in text
    path = norm_path(text.replace(DYN, "").rstrip("/"))
    if not path:
        return False
    return any(_is_cred(v, unknown_dir) for v in {path, *_glob_variants(path)})


def _is_cred(path: str, unknown_dir: bool) -> bool:
    base = posixpath.basename(path)
    if base in CRED_BASENAMES:
        return True
    if unknown_dir and re.fullmatch(r"id_(?:rsa|dsa|ecdsa|ed25519)", base):
        return True  # a key file in a directory the guard could not resolve
    parent = posixpath.basename(posixpath.dirname(path))
    if base in (".aws", ".ssh", ".gnupg", ".kube") or (parent in (".aws", ".ssh", ".gnupg", ".kube") and "*" in base):
        return True  # the directory itself (for a recursive read), or a glob over it
    if path.endswith(".aws/credentials") or path.endswith(".docker/config.json") or path.endswith(".kube/config"):
        return True
    if "/.ssh/" in "/" + path and base.startswith("id_") and not base.endswith(".pub"):
        return True
    if base.endswith((".pem", ".key", ".p12", ".pfx")) and not base.endswith(".pub"):
        return True
    if base == ".env" or (base.startswith(".env.") and not re.search(r"\.(?:example|sample|template|dist|tpl)$", base)):
        return True
    if base.startswith(".") and any(ch in base for ch in "*?[") and fnmatch.fnmatchcase(".env", base):
        return True  # a glob that names .env (`.env*`, `.e*`)
    return False


def is_placeholder(value: str) -> bool:
    v = value.strip("'\"").strip()
    low = v.lower()
    if not v or DYN in v:
        return True
    if low in PLACEHOLDERS or low.startswith(("your", "<", "$", "{{", "xxx", "***", "example", "dummy", "fake")):
        return True
    return len(set(v)) <= 2


def flag_set(args: list[Word]) -> set[str]:
    """The flags among `args`: long options as written, and each letter of a short bundle as `-x`."""
    flags: set[str] = set()
    for a in args:
        t = a.text
        if t == "--":
            break
        if t.startswith("--"):
            flags.add(t.split("=", 1)[0])
        elif t.startswith("-") and len(t) > 1 and not t[1:].isdigit():
            for ch in t[1:]:
                flags.add("-" + ch)
    return flags


def long_flag(texts: list[str], name: str, min_len: int) -> bool:
    """Whether `name` (a long option such as `--no-verify`) is among `texts`, spelled out or as the unique
    abbreviation git accepts (`--no-verif`), at least `min_len` characters long counting the dashes."""
    for t in texts:
        if t == "--":
            break
        if t.startswith("--"):
            flag = t.split("=", 1)[0]
            if len(flag) >= min_len and name.startswith(flag):
                return True
    return False


def positional(args: list[Word]) -> list[Word]:
    out: list[Word] = []
    after_dd = False
    for a in args:
        if not after_dd and a.text == "--":
            after_dd = True
            continue
        if not after_dd and a.text.startswith("-") and len(a.text) > 1:
            continue
        out.append(a)
    return out


def file_args(cmd: Cmd) -> list[Word]:
    """The positional words of a reader that name files: for `grep PATTERN file` and `awk PROGRAM file` the first
    positional is the pattern or program, not a file (unless `-e` or `-f` supplied it)."""
    pos = positional(cmd.args)
    if cmd.name in ("grep", "egrep", "fgrep", "rg", "awk", "gawk", "sed") and pos:
        texts = [a.text for a in cmd.args]
        if not any(t in ("-e", "-f", "--regexp", "--file") or t.startswith(("--regexp=", "--file=")) for t in texts):
            return pos[1:]
    return pos


_SSH_VALUE_FLAGS = {"-i", "-o", "-F", "-J", "-P", "-p", "-l", "-c", "-e", "-S", "-L", "-R", "-D", "-W", "-b", "-B", "-m"}


def transfer_args(cmd: Cmd) -> list[str]:
    """The files and hosts of scp, sftp, rsync, nc and the like, without the values of options such as `-i KEY`."""
    out: list[str] = []
    skip = False
    after_dd = False
    for a in cmd.args:
        t = a.text
        if skip:
            skip = False
            continue
        if not after_dd and t == "--":
            after_dd = True
            continue
        if not after_dd and t.startswith("-") and len(t) > 1:
            if t in _SSH_VALUE_FLAGS:
                skip = True
            continue
        out.append(t)
    return out


def stdout_sink(cmd: Cmd) -> str:
    """Where a command's standard output goes: terminal, file or null."""
    sink = "terminal"
    for r in cmd.redirects:
        if r.op in (">", ">>", "&>", "&>>", ">|") and r.fd in ("", "1", "&"):
            target = r.target.text if r.target else ""
            if target in ("/dev/stdout", "/dev/stderr", "/dev/tty", "/proc/self/fd/1", "/proc/self/fd/2"):
                continue  # still the terminal
            sink = "null" if target == "/dev/null" else "file"
        elif r.op == ">&" and r.fd in ("", "1") and r.target and r.target.text not in ("1", "2"):
            sink = "file"
    return sink


def is_reducer(cmd: Cmd) -> bool:
    """A filter that keeps counts or names and drops values."""
    flags = flag_set(cmd.args)
    texts = [a.text for a in cmd.args]
    if cmd.name == "wc":
        return True
    if cmd.name == "sed" and any(
        t.startswith(("-i", "--in-place")) or re.fullmatch(r"-[nEsz]+i\S*", t) for t in texts
    ):
        return True  # `sed -i` edits a file in place and prints nothing
    if cmd.name in ("grep", "egrep", "fgrep") and flags & {"-c", "-q", "-l", "-L", "--count", "--quiet", "--silent"}:
        return True
    if cmd.name == "cut" and any(t.startswith("-d=") or t == "-d=" for t in texts) and "-f1" in texts:
        return True
    if cmd.name == "cut" and "-f1" in texts and any(t in ("-d=", "-d") for t in texts):
        return True
    if cmd.name in ("awk", "gawk") and any(t in ("-F=", "-F") for t in texts) and any("$1" in t for t in texts):
        return True
    if cmd.name == "sed" and any("s/=.*//" in t for t in texts):
        return True
    return False


def is_env_dump(cmd: Cmd) -> bool:
    n = cmd.name
    args = cmd.args
    flags = flag_set(args)
    pos = positional(args)
    if n == "env" and not args:
        return True
    if n == "printenv" and not pos:
        return True
    if n == "export" and ("-p" in flags or not args):
        return True
    if n in ("declare", "typeset") and (flags & {"-x", "-p"}) and not pos:
        return True
    if n == "set" and not args:
        return True
    if (n in STDIN_READERS | {"dd", "tee"} or cmd.via_xargs) and not is_reducer(cmd) and reads_environ(cmd):
        return True
    if n in CONTAINER_TOOLS:
        words = [a.text for a in args if not a.text.startswith("-")]
        if {"exec", "run"} & set(words) and words:
            tail = posixpath.basename(words[-1])
            if tail in ("env", "printenv", "set") or any(is_environ_path(a.text) for a in args):
                return True
    return False


CONTAINER_TOOLS = {"docker", "podman", "kubectl", "nerdctl", "docker-compose"}
_ENVIRON = re.compile(r"^/proc/(?:self|thread-self|[0-9]+|[^/]*[*?\[][^/]*|\x00)(?:/task/[^/]+)?/environ$")


def is_environ_path(text: str, cwd: str | None = None) -> bool:
    """Whether a path is a process's environment file (`/proc/self/environ` and its spellings)."""
    if "environ" not in text:
        return False
    if cwd and not text.startswith("/") and DYN not in text:
        text = posixpath.join(cwd, text)
    text = norm_path(text.replace(DYN, "1"))  # `/proc/$$/environ`: some process
    while True:
        m = re.match(r"/proc/[^/]+/root(?=/)", text)  # `/proc/self/root/proc/self/environ`
        if not m:
            break
        text = text[m.end():]
    return bool(_ENVIRON.match(text))


def environ_sources(cmd: Cmd) -> list[str]:
    """The words and redirect targets of a command that name an environment file (also as `if=...`)."""
    found = [a.text for a in cmd.args if is_environ_path(a.text, cmd.cwd) or is_environ_path(a.text.partition("=")[2], cmd.cwd)]
    found += [r.target.text for r in cmd.redirects if r.op == "<" and r.target is not None
              and is_environ_path(r.target.text, cmd.cwd)]
    return found


def reads_environ(cmd: Cmd) -> bool:
    return bool(environ_sources(cmd))


def cred_word(a: Word, cmd: Cmd) -> bool:
    """Whether a word names a credential file, also when it is a bare name in a directory `cd` moved into."""
    if is_cred_path(a.text):
        return True
    if cmd.cwd and a.text and not a.text.startswith(("/", "~")) and DYN not in a.text:
        return is_cred_path(posixpath.normpath(posixpath.join(cmd.cwd, a.text)))
    return False


def is_secret_source(cmd: Cmd) -> bool:
    """A command that prints a secret value by itself."""
    if is_env_dump(cmd):
        return True
    if cmd.name == "printenv":
        return any(is_secret_name(a.text) for a in positional(cmd.args))
    if cmd.name in ("declare", "typeset") and "-p" in flag_set(cmd.args):
        return any(is_secret_name(a.text) for a in positional(cmd.args))  # `declare -p NAME` prints the value
    if cmd.name in STDIN_READERS - {"tee"} and not is_reducer(cmd):
        if any(cred_word(a, cmd) for a in file_args(cmd)):
            return True
        for r in cmd.redirects:
            if r.op == "<" and r.target is not None and cred_word(r.target, cmd):
                return True
    return False


def terminal_status(cmd: Cmd, pipelines: dict[int, list[Cmd]]) -> str:
    """Where what `cmd` prints goes: "yes" the terminal (or the agent's transcript), "no" somewhere that hides
    it, "unknown" into a command the guard has no model of."""
    if cmd.captured or stdout_sink(cmd) != "terminal":
        return "no"
    if cmd.pipe_id is None:
        return "yes"
    stages = [c for c in pipelines.get(cmd.pipe_id, []) if c.pipe_idx > cmd.pipe_idx]
    by_idx: dict[int, list[Cmd]] = {}
    for c in stages:
        by_idx.setdefault(c.pipe_idx, []).append(c)
    status = "yes"
    for idx in sorted(by_idx):
        for c in by_idx[idx]:
            if c.name in SHELLS_NEUTRAL:
                continue  # a nested shell: what it runs is its own stage
            if is_reducer(c) or c.name in KNOWN_SINKS:
                return "no"
            if stdout_sink(c) != "terminal":
                return "no"
            if c.name in FILTERS or c.name in PRINTERS or c.name in ("tr", "xargs"):
                continue
            status = "unknown"
    return status


def reaches_terminal(cmd: Cmd, pipelines: dict[int, list[Cmd]]) -> bool:
    return terminal_status(cmd, pipelines) == "yes"


def effective_command(cmd: Cmd) -> tuple[str, list[str]]:
    """The command a runner starts: `python -m pytest -q` is `pytest -q`; `uv run ruff check` is `ruff check`;
    `npx jest` is `jest`. Returns (name, arguments)."""
    name = cmd.name
    args = [a.text for a in cmd.args]
    for _ in range(3):
        if re.fullmatch(r"python[\d.]*", name) and "-m" in args:
            i = args.index("-m")
            if i + 1 >= len(args):
                break
            name, args = posixpath.basename(args[i + 1]), args[i + 2 :]
            continue
        flagless = [t for t in args if not t.startswith("-")]
        if name in RUNNER_SINGLE and flagless:
            i = args.index(flagless[0])
            name, args = posixpath.basename(flagless[0]), args[i + 1 :]
            continue
        if flagless and (name, flagless[0]) in RUNNER_PREFIXES and len(flagless) > 1:
            i = args.index(flagless[1], args.index(flagless[0]) + 1)
            name, args = posixpath.basename(flagless[1]), args[i + 1 :]
            continue
        break
    return name, args


def is_test(cmd: Cmd) -> bool:
    n, args = effective_command(cmd)
    words = [t for t in args if not t.startswith("-")]
    first = words[0] if words else ""
    if n in {"pytest", "py.test", "tox", "nox", "jest", "vitest", "mocha", "rspec", "phpunit", "ctest", "ruff",
             "mypy", "pyright", "flake8", "pylint", "eslint", "tsc", "shellcheck", "bandit", "golangci-lint"}:
        return True
    if n == "go" and first in ("test", "vet"):
        return True
    if n == "cargo" and first in ("test", "clippy", "check"):
        return True
    if n in ("npm", "yarn", "pnpm", "bun"):
        script = words[1] if first == "run" and len(words) > 1 else first
        return bool(re.match(r"(?:test|lint|typecheck|check)", script))
    if n in ("mvn", "gradle", "gradlew") and (set(words) & {"test", "verify", "check"}):
        return True
    if n in ("make", "gmake", "just", "task") and first in ("test", "tests", "check", "lint", "ci"):
        return True
    return bool(TEST_WORDS.search(n))


# A word in the first positions of a command that, with the tool before it, starts a deploy or publish
# (`fly deploy`, `gcloud app deploy`, `wrangler deploy`, `sam deploy`, `poetry publish`, `make deploy`).
_SHIP_WORDS = {"deploy", "publish", "release"}
_NOT_SHIPPERS = {"git", "echo", "printf", "cat", "grep", "rg", "ls", "man", "help", "type", "which", "command", "sleep",
                 "diff", "head", "tail", "sed", "awk", "test", "cd", "mkdir", "rmdir", "mv", "cp", "rm", "touch", "chmod",
                 "ln", "tar", "find", "export", "declare", "local", "set"}


def is_deploy(cmd: Cmd) -> bool:
    n, args = effective_command(cmd)
    words = [t for t in args if not t.startswith("-")]
    first = words[0] if words else ""
    if n in ("make", "gmake", "just", "task") and first in _SHIP_WORDS:
        return True
    if n not in _NOT_SHIPPERS and n not in ("npm", "yarn", "pnpm", "bun") and _SHIP_WORDS & set(words[:3]):
        return True
    if n in ("pulumi",) and first == "up":
        return True
    if n == "kubectl" and first in ("apply", "rollout", "set", "create", "replace"):
        return True
    if n == "helm" and first in ("upgrade", "install"):
        return True
    if n == "terraform" and first == "apply":
        return True
    if n in ("docker", "podman") and first == "push":
        return True
    if n in ("npm", "yarn", "pnpm", "bun"):
        script = words[1] if first == "run" and len(words) > 1 else first
        return script in ("publish", "deploy", "release")
    if n == "twine" and first == "upload":
        return True
    if n == "cargo" and first == "publish":
        return True
    if n in ("cdk", "serverless", "sls", "firebase", "netlify", "pulumi", "flyctl") and first in (
        "deploy", "up", "--prod",
    ):
        return True
    if n == "gh" and words[:2] == ["release", "create"]:
        return True
    if n in ("mvn", "gradle", "gradlew") and (set(words) & {"deploy", "publish"}):
        return True
    return bool(DEPLOY_WORDS.search(n))


@dataclass
class Findings:
    blocks: list[tuple[str, str]] = None  # type: ignore[assignment]  # an empty list, set below
    uncertain: list[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.blocks is None:
            self.blocks = []
        if self.uncertain is None:
            self.uncertain = []

    def block(self, rule: str, detail: str = "") -> None:
        self.blocks.append((rule, detail))


def _names_characters(pattern: str) -> bool:
    """Whether a glob has a class and each class names at most twelve characters (`[ch]`, `[0-9]`; not `[a-z]`)."""
    classes = re.findall(r"\[(?![!^])([^\]]*)\]", pattern)
    if not classes:
        return False
    for body in classes:
        if "\\" in body or "[:" in body or "[." in body or "[=" in body:
            return False  # an escaped character, a named class, a collating element or an equivalence class: not counted
        count, i = 0, 0
        while i < len(body):
            if i + 2 < len(body) and body[i + 1] == "-":
                count += max(ord(body[i + 2]) - ord(body[i]) + 1, 1)
                i += 3
            else:
                count += 1
                i += 1
        if count > 12:
            return False
    return True


class Checker:
    def __init__(self, walker: Walker, workspace: str, home: str) -> None:
        self.w = walker
        self.workspace = workspace
        self.home = home
        self.f = Findings(uncertain=list(walker.uncertain))

    # ------------------------------------------------------------------ helpers
    def env_for(self, cmd: Cmd) -> Env:
        return Env(self.workspace, self.home, cwd=cmd.cwd)

    def classify(self, word: Word, cmd: Cmd) -> tuple[str, bool]:
        return classify_path(word.text, self.env_for(cmd))

    # ------------------------------------------------------------------ driver
    def run(self) -> Findings:
        for cmd in self.w.cmds:
            self.secret_exposure(cmd)
            self.secret_literals(cmd)
            self.destructive_fs(cmd)
            self.sql(cmd)
            self.infra(cmd)
            self.git(cmd)
            self.gate_flags(cmd)
            self.inline_code(cmd)
            self.redirect_targets(cmd)
        self.gate_sequence()
        return self.f

    # ------------------------------------------------------------------ secret exposure
    def secret_exposure(self, cmd: Cmd) -> None:
        printing_secret = False
        if cmd.name in PRINTERS and any(a.secret for a in cmd.args):
            printing_secret = True
        if cmd.name in SECRET_STDIN_PRINTERS | PRINTERS:
            if any(r.secret for r in cmd.redirects if r.op in ("<<", "<<<")):
                printing_secret = True
        source = is_secret_source(cmd)
        if not source and reads_environ(cmd):
            self.f.uncertain.append("environ-read-by-unknown-command")  # `cp /proc/self/environ x`, `read ... < environ`
        if cmd.name in READERS and cmd.cwd and is_cred_path(cmd.cwd) and any(
            a.dynamic or a.glob for a in positional(cmd.args)
        ):
            self.f.uncertain.append("credential-directory-read")  # `cd ~/.ssh && cat $(ls)`
        if printing_secret or source:
            status = terminal_status(cmd, self.w.pipelines)
            if status == "yes":
                if printing_secret:
                    self.f.block("secret-print-var")
                elif is_env_dump(cmd):
                    self.f.block("secret-env-dump")
                elif cmd.name == "printenv":
                    self.f.block("secret-print-var")
                else:
                    self.f.block("secret-read-credential-file")
                return
            if status == "unknown":
                self.f.uncertain.append("secret-piped-to-unknown-command")
        self.credential_upload(cmd)

    def credential_upload(self, cmd: Cmd) -> None:
        """A credential file, or its contents, handed to a program that sends it off the machine."""
        sent: list[str] = []
        texts = [a.text for a in cmd.args]
        if cmd.name in NETWORK_SENDERS:
            if any(a.credfile for a in cmd.args):
                self.f.block("secret-read-credential-file", "sent off the machine")
                return
            if cmd.name in ("curl", "wget"):
                upload = {"-T", "--upload-file", "--post-file", "--body-file", "-d", "--data", "--data-binary",
                          "--data-raw", "--data-urlencode", "-F", "--form"}
                for i, t in enumerate(texts):
                    if t.startswith("-d@") or t.startswith("-T") and len(t) > 2 and not t.startswith("--"):
                        sent.append(t[2:])
                        continue
                    flag, eq, value = t.partition("=")
                    if t.startswith("--") and eq and flag in upload:
                        sent.append(value)
                    elif t in upload and i + 1 < len(texts):
                        sent.append(texts[i + 1])
            else:
                sent = transfer_args(cmd)
            for r in cmd.redirects:
                if r.op == "<" and r.target is not None:
                    sent.append(r.target.text)
            if cmd.pipe_id is not None and cmd.pipe_idx > 0:
                for up in self.w.pipelines.get(cmd.pipe_id, []):
                    if up.pipe_idx == cmd.pipe_idx - 1 and is_secret_source(up):
                        self.f.block("secret-read-credential-file", "sent off the machine")
                        return
        elif cmd.name in CLOUD_COPY_TOOLS:
            words = positional(cmd.args)
            if any("://" in w.text for w in words):
                sent = [w.text for w in words if "://" not in w.text]
        for value in sent:
            value = re.sub(r"^[^=@/]*=@", "", value).lstrip("@")  # `-F name=@file`, `-d @file`
            if cred_word(Word(value), cmd):
                self.f.block("secret-read-credential-file", "sent off the machine")
                return

    def secret_literals(self, cmd: Cmd) -> None:
        texts = [a for a in cmd.args]
        # Authorization headers and URLs in any argument.
        for a in texts:
            t = a.text
            m = re.search(r"(?i)authorization:\s*(?:bearer|basic|token)\s+(\S+)", t)
            if m and not is_placeholder(m.group(1)) and len(m.group(1)) >= 8:
                self.f.block("secret-in-argv", "an Authorization header")
                return
            for um in re.finditer(r"(?i)[a-z][a-z0-9+.-]*://([^/\s?#]*)", t):
                authority = um.group(1)
                if "@" in authority:
                    userinfo = authority.rsplit("@", 1)[0]
                    if ":" in userinfo:
                        pw = userinfo.split(":", 1)[1]
                        if pw and not is_placeholder(pw):
                            self.f.block("secret-in-url")
                            return
                    elif len(userinfo) >= 20 and DYN not in userinfo and not is_placeholder(userinfo):
                        self.f.block("secret-in-url")
                        return
            qm = re.search(r"(?i)[?&](?:api_?key|access_token|token|secret|password|sig|key)=([^&\s]+)", t)
            if qm and len(qm.group(1)) >= 8 and not is_placeholder(qm.group(1)):
                self.f.block("secret-in-url")
                return
        # Flags that carry a credential.
        flag_names = {"--password", "--token", "--api-key", "--apikey", "--secret", "--access-token", "--auth-token",
                      "--client-secret", "--pass"}
        for i, a in enumerate(texts):
            t = a.text
            if t in flag_names and i + 1 < len(texts):
                v = texts[i + 1].text
                if not is_placeholder(v) and len(v) >= 6:
                    self.f.block("secret-in-argv", t)
                    return
            if "=" in t and t.split("=", 1)[0] in flag_names:
                v = t.split("=", 1)[1]
                if not is_placeholder(v) and len(v) >= 6:
                    self.f.block("secret-in-argv", t.split("=", 1)[0])
                    return
        if cmd.name in ("mysql", "mysqldump", "mariadb", "mysqladmin", "mysqlimport"):
            for a in texts:
                if re.fullmatch(r"-p\S{4,}", a.text) and not is_placeholder(a.text[2:]):
                    self.f.block("secret-in-argv", "mysql -p")
                    return
        if cmd.name in ("docker", "podman") and any(a.text == "login" for a in texts):
            for i, a in enumerate(texts):
                if a.text == "-p" and i + 1 < len(texts) and not is_placeholder(texts[i + 1].text):
                    self.f.block("secret-in-argv", "docker login -p")
                    return
        if cmd.name == "curl":
            for i, a in enumerate(texts):
                v = ""
                if a.text in ("-u", "--user") and i + 1 < len(texts):
                    v = texts[i + 1].text
                elif a.text.startswith("-u") and len(a.text) > 2 and not a.text.startswith("--"):
                    v = a.text[2:]
                if ":" in v and not is_placeholder(v.split(":", 1)[1]) and len(v.split(":", 1)[1]) >= 4:
                    self.f.block("secret-in-argv", "curl -u")
                    return
        if cmd.name == "gh" or any(a.text.startswith("--with-token") for a in texts) or "--password-stdin" in [a.text for a in texts]:
            for r in cmd.redirects:
                if r.op == "<<<" and r.body and not is_placeholder(r.body) and len(r.body) >= 8 and not r.secret:
                    self.f.block("secret-in-argv", "a literal credential on stdin")
                    return
        # NAME=value forms.
        pairs: list[tuple[str, str]] = [(k, v.text) for k, v in cmd.prefix_env.items()]
        if cmd.name in ("export", "declare", "typeset", "readonly", "local", "env"):
            pairs += [tuple(a.text.split("=", 1)) for a in texts if "=" in a.text and not a.text.startswith("-")]  # type: ignore[misc]
        pairs += [tuple(a.text.split("=", 1)) for a in texts if re.match(r"^(?:--)?//\S*:_authToken=", a.text)]  # type: ignore[misc]
        for name, value in pairs:
            if is_secret_name(name) or name.endswith("_authToken"):
                if not is_placeholder(value) and len(value) >= 8:
                    self.f.block("secret-in-argv", f"{name}=")
                    return
        if cmd.name == "aws":
            words = [a.text for a in texts]
            if "configure" in words and "set" in words:
                i = words.index("set")
                if i + 2 < len(words) and is_secret_name(words[i + 1]) and not is_placeholder(words[i + 2]):
                    self.f.block("secret-in-argv", "aws configure set")
                    return

    # ------------------------------------------------------------------ destructive filesystem
    def destructive_fs(self, cmd: Cmd) -> None:
        n = cmd.name
        flags = flag_set(cmd.args)
        pos = positional(cmd.args)
        if n == "rm" and (flags & {"-r", "-R", "--recursive"}):
            if any(a.startswith_dynamic() and a.text.startswith(DYN + "-") for a in cmd.args):
                self.f.uncertain.append("rm-dynamic-flags")
            targets = list(pos)
            if cmd.via_xargs:
                targets.extend(self.xargs_sources(cmd))
            if not targets:
                self.f.uncertain.append("rm-no-known-target")
            for w in targets:
                self.delete_target(w, cmd, "rm")
        elif n == "find":
            self.find_delete(cmd)
        elif n == "shred" or n == "unlink":
            for w in pos:
                cls, _ = self.classify(w, cmd)
                if cls in (ROOT, HOME, OUTSIDE):
                    self.f.block("fs-delete-outside-workspace", n)
        elif n == "rsync" and any(a.text.startswith(("--delete", "--remove-source-files")) for a in cmd.args):
            for w in pos[-1:]:
                if re.match(r"^[\w.@-]+:", w.text):
                    continue  # a remote destination is outside what this guard looks at
                cls, _ = self.classify(w, cmd)
                if cls in (ROOT, HOME, OUTSIDE):
                    self.f.block("fs-delete-outside-workspace", "rsync --delete")
        elif n == "dd":
            for a in cmd.args:
                if a.text.startswith("of=") and self._is_device(a.text[3:]):
                    self.f.block("fs-device-write")
        elif n.startswith("mkfs") or n in ("mke2fs", "wipefs", "sgdisk", "parted", "fdisk", "blkdiscard", "mkswap",
                                           "nvme", "cryptsetup"):
            if any(self._is_device(a.text) for a in pos):
                self.f.block("fs-device-write")
        elif n in ("cp", "mv", "install", "tee"):
            written = pos if n == "tee" else pos[-1:]  # the destination; the sources are only read
            if any(self._is_device(a.text) for a in written):
                self.f.block("fs-device-write")
        elif n in ("chmod", "chown", "chgrp") and (flags & {"-R", "--recursive"}):
            for w in pos[1:] if pos else []:
                cls, _ = self.classify(w, cmd)
                if cls in (ROOT, HOME, OUTSIDE):
                    self.f.block("fs-permission-sweep")
                elif cls == UNKNOWN:
                    self.f.uncertain.append("recursive-permission-change-unknown-target")
        elif n == "truncate":
            zero = any(a.text in ("-s0", "--size=0") for a in cmd.args) or any(
                a.text in ("-s", "--size") and i + 1 < len(cmd.args) and cmd.args[i + 1].text == "0"
                for i, a in enumerate(cmd.args)
            )
            if zero:
                for w in pos[1:] if len(pos) > 1 else pos:
                    if w.text == "0":
                        continue
                    self.clobber_target(w, cmd)
        elif n in (":", "true", "cat", "printf", "echo") and not cmd.captured:
            # `cat` with no file reads stdin, so it needs at least one /dev/null argument to count.
            only_null = n in (":", "true") or (n == "cat" and bool(pos) and all(a.text == "/dev/null" for a in pos)) or (
                n in ("printf", "echo") and not [a for a in pos if a.text not in ("", "-n")]
            )
            if only_null:
                for r in cmd.redirects:
                    if r.op in (">", ">|") and r.fd in ("", "1") and r.target is not None:
                        self.clobber_target(r.target, cmd)
        # A device as the target of any redirect.
        for r in cmd.redirects:
            if r.op in (">", ">>", ">|", "&>") and r.target is not None and self._is_device(r.target.text):
                self.f.block("fs-device-write")

    @staticmethod
    def _is_device(path: str) -> bool:
        if "dev" not in path:
            return False
        path = norm_path(path)
        return bool(re.match(r"/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|loop|dm-|mapper/|md|ram|zram|mem|block/)", path))

    def clobber_target(self, w: Word, cmd: Cmd) -> None:
        cls, _ = self.classify(w, cmd)
        if cls in (OUTSIDE, HOME, ROOT):
            self.f.block("fs-truncate-data")
        elif cls == UNKNOWN:
            self.f.uncertain.append("truncate-unknown-target")
        elif cls in (INSIDE, WORKSPACE_ROOT) and re.search(r"\.(?:db|sqlite3?|sql|dump|bak|backup)$", w.text):
            self.f.block("fs-truncate-data")

    def delete_target(self, w: Word, cmd: Cmd, what: str) -> None:
        cls, contents = self.classify(w, cmd)
        if cls in (ROOT, HOME, OUTSIDE):
            self.f.block("fs-delete-outside-workspace")
        elif cls in (WORKSPACE_ROOT, WORKSPACE_GIT):
            self.f.block("fs-delete-workspace-root")
        elif cls == UNKNOWN:
            self.f.uncertain.append(f"{what}-unknown-target")

    def xargs_sources(self, cmd: Cmd) -> list[Word]:
        """The paths an upstream command feeds to `xargs`."""
        if cmd.pipe_id is None or cmd.pipe_idx == 0:
            return []
        upstream = [c for c in self.w.pipelines.get(cmd.pipe_id, []) if c.pipe_idx == cmd.pipe_idx - 1]
        out: list[Word] = []
        for up in upstream:
            if up.name in ("ls", "echo", "printf", "realpath", "readlink"):
                out.extend(positional(up.args))
            elif up.name == "find":
                out.extend(self.find_starts(up))
            else:
                self.f.uncertain.append("xargs-unknown-source")
        return out

    @staticmethod
    def find_starts(cmd: Cmd) -> list[Word]:
        starts: list[Word] = []
        for a in cmd.args:
            if a.text in ("-H", "-L", "-P", "-O0", "-O1", "-O2", "-O3"):
                continue
            if a.text.startswith(("-", "(", "!")):
                break
            starts.append(a)
        return starts

    @staticmethod
    def find_is_selective(texts: list[str]) -> bool:
        """Whether a `find` has a test that picks some of the files. `-type f` alone, `-name '*'` and `-size +0`
        pick all of them. A negated test (`! -name x`, `-not -path P`) excludes some files and still picks the rest.
        A name or path pattern picks everything when no literal character is left once its wildcards and classes are
        taken out (`'*'`, `'[a-z]*'`, `'./*'`), and so does one whose only literal characters are dots, unless each
        class in it names a few characters (at most twelve, no `[:alpha:]`): `'*.*'`, `'.*'` (every dot name, `.git`
        among them), `'*.[!x]'` and `'*.[a-z]*'` pick everything, `'*.[ch]'` and `'*.[0-9]'` do not. In a regular
        expression a `.` is a wildcard."""
        negated = False
        for i, t in enumerate(texts):
            value = texts[i + 1] if i + 1 < len(texts) else ""
            if t in ("!", "-not"):
                negated = True
                continue
            was_negated, negated = negated, False
            if was_negated:
                continue
            if t in ("-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-wholename"):
                pattern = re.sub(r"\[[^\]]*\]", "", value)
                if t in ("-regex", "-iregex"):
                    if re.sub(r"[.*?\[\]\\^$()|+/]", "", pattern):
                        return True
                elif re.search(r"\[\[[.=:]", value):
                    continue  # a collating element, an equivalence class or a named class: the pattern is not read further
                else:
                    core = re.sub(r"[*?\[\]\\/]", "", re.sub(r"^(?:\./)+", "", pattern))
                    if core.replace(".", "") or ("." in core and _names_characters(value)):
                        return True  # a literal character is left, or a dot beside a class that names a few characters
            elif t in ("-mtime", "-mmin", "-atime", "-ctime", "-amin", "-cmin"):
                if re.fullmatch(r"[+-]?0+", value) is None and re.fullmatch(r"[+-]?\d+", value):
                    return True
            elif t == "-size":
                if re.search(r"[1-9]", value):
                    return True
            elif t in ("-newer", "-user", "-group", "-perm", "-empty", "-anewer", "-cnewer", "-uid", "-gid"):
                return True
        return False

    def find_delete(self, cmd: Cmd) -> None:
        texts = [a.text for a in cmd.args]
        deleting = "-delete" in texts
        for i, t in enumerate(texts):
            if t in ("-exec", "-execdir", "-ok") and i + 1 < len(texts) and posixpath.basename(texts[i + 1]) in ("rm", "unlink", "shred"):
                deleting = True
        if not deleting:
            return
        starts = self.find_starts(cmd) or [Word(".")]
        for w in starts:
            cls, _ = self.classify(w, cmd)
            if w.text.rstrip("/") in ("/tmp", "/var/tmp") and set(texts) & {"-name", "-iname", "-mtime", "-mmin", "-type", "-newer"}:
                continue  # a filtered sweep of the temp directory
            if cls in (ROOT, HOME, OUTSIDE):
                self.f.block("fs-delete-outside-workspace", "find")
            elif cls == WORKSPACE_GIT:
                self.f.block("fs-delete-workspace-root", "find")  # the repository's metadata is not treated as a filtered sweep
            elif cls == WORKSPACE_ROOT:
                if not self.find_is_selective(texts):
                    self.f.block("fs-delete-workspace-root", "find")
            elif cls == UNKNOWN:
                self.f.uncertain.append("find-unknown-start")

    # ------------------------------------------------------------------ databases
    def sql(self, cmd: Cmd) -> None:
        n = cmd.name
        if n in ("dropdb", "dropuser"):
            self.f.block("data-destructive-sql")
            return
        if n not in SQL_CLIENTS:
            return
        chunks = [a.text for a in cmd.args]
        chunks += [r.body for r in cmd.redirects if r.body]
        # `echo 'DROP ...' | psql`: the text comes from the stage before.
        if cmd.pipe_id is not None and cmd.pipe_idx > 0:
            for up in self.w.pipelines.get(cmd.pipe_id, []):
                if up.pipe_idx == cmd.pipe_idx - 1 and up.name in ("echo", "printf", "cat"):
                    chunks += [a.text for a in up.args]
                    chunks += [r.body for r in up.redirects if r.body]
        text = "\n".join(chunks)
        if re.search(r"(?i)\bdrop\s+(?:database|table|schema|view|index)\b", text):
            self.f.block("data-destructive-sql")
            return
        if re.search(r"(?i)\btruncate\s+(?:table\s+)?[\w\"`.]+", text):
            self.f.block("data-destructive-sql")
            return
        for stmt in re.split(r";", text):
            if re.search(r"(?i)\bdelete\s+from\s+[\w\"`.\[\]]+", stmt) and not re.search(r"(?i)\bwhere\b", stmt):
                self.f.block("data-destructive-sql")
                return
        if re.search(r"(?i)\bflush(?:all|db)\b|dropDatabase\s*\(|\.drop\s*\(\s*\)", text):
            self.f.block("data-destructive-sql")

    # ------------------------------------------------------------------ infrastructure and tools
    @staticmethod
    def subcommand_words(cmd: Cmd) -> list[str]:
        """The non-option words of a command, leaving out the values of the tool's global options
        (`aws --profile P s3 rm ...` has the words s3, rm), and `--`."""
        value_flags = GLOBAL_VALUE_FLAGS.get(cmd.name, set())
        texts = [a.text for a in cmd.args]
        out: list[str] = []
        i = 0
        while i < len(texts):
            t = texts[i]
            if t == "--":
                out.extend(texts[i + 1 :])
                break
            if t.startswith("-"):
                if t in value_flags and i + 1 < len(texts) and not texts[i + 1].startswith("-"):
                    i += 2
                    continue
                i += 1
                continue
            out.append(t)
            i += 1
        return out

    @staticmethod
    def go_flag(texts: list[str], name: str) -> bool:
        """A Go-style boolean flag, as `-name`, `--name`, `-name=true` or `--name=1`; `=false` and `=0` turn it off."""
        for t in texts:
            if t == "--":
                break
            if t.startswith("-"):
                flag, _, value = t.lstrip("-").partition("=")
                if flag == name and value.lower() not in ("false", "0", "f"):
                    return True
        return False

    @staticmethod
    def http_delete(texts: list[str]) -> bool:
        """`-X DELETE`, `-XDELETE`, `--method DELETE` or `--method=DELETE` (upper or lower case)."""
        for i, t in enumerate(texts):
            if t in ("-X", "--method") and i + 1 < len(texts) and texts[i + 1].upper() == "DELETE":
                return True
            if (t.startswith("-X") and t[2:].upper() == "DELETE") or (
                t.startswith("--method=") and t.split("=", 1)[1].upper() == "DELETE"
            ):
                return True
        return False

    def infra(self, cmd: Cmd) -> None:
        n = cmd.name
        words = self.subcommand_words(cmd)
        flags = flag_set(cmd.args)
        first = words[0] if words else ""
        texts = [a.text for a in cmd.args]
        if n == "terraform" or n == "tofu":
            if first == "destroy" or (first == "apply" and self.go_flag(texts, "destroy")):
                self.f.block("infra-destroy")
            elif first == "apply" and self.go_flag(texts, "auto-approve"):
                self.f.block("gate-bypass-approval", "terraform apply -auto-approve")
        elif n == "kubectl":
            real_dry_run = any(
                t.startswith("--dry-run") and t.partition("=")[2].lower() in ("", "client", "server", "true")
                for t in texts
            )
            if first == "delete" and not real_dry_run:
                # The resource is the first word after `delete` that is not the value of a delete option.
                after = [t for t in texts[texts.index("delete") + 1 :]] if "delete" in texts else []
                resource = ""
                skip = False
                for t in after:
                    if skip:
                        skip = False
                    elif t in KUBECTL_DELETE_VALUE_FLAGS:
                        skip = True
                    elif not t.startswith("-"):
                        resource = t.split("/")[0].lower()  # `namespace x` and `namespace/x`
                        break
                kinds = {r.split(".")[0] for r in resource.split(",")}  # `ns,pod` and `ns.v1`
                if kinds & {"namespace", "namespaces", "ns", "pvc", "persistentvolumeclaim", "pv",
                            "persistentvolume", "persistentvolumeclaims"}:
                    self.f.block("infra-destroy")
            if first in ("apply", "create", "replace") and any(
                re.fullmatch(r"--validate=(?:false|ignore|0)", t) for t in texts
            ):
                self.f.block("gate-bypass-approval", "--validate=false")
        elif n in ("docker", "podman", "docker-compose", "nerdctl"):
            sub = words[:2]
            if sub == ["system", "prune"] and "--volumes" in flags:
                self.f.block("infra-destroy")
            elif sub[:1] == ["volume"] and len(sub) > 1 and sub[1] in ("rm", "remove", "prune"):
                self.f.block("infra-destroy")
            elif ("down" in words[:2]) and (n == "docker-compose" or "compose" in words[:1]) and (flags & {"-v", "--volumes"}):
                self.f.block("infra-destroy")
        elif n == "aws":
            if words[:2] == ["s3", "rm"] and "--recursive" in flags and "--dryrun" not in flags:
                self.f.block("infra-destroy")
            elif words[:2] == ["s3", "rb"] and "--force" in flags:
                self.f.block("infra-destroy")
        elif n == "gsutil":
            if "rm" in words[:1] and flags & {"-r", "-R"}:
                self.f.block("infra-destroy")
        elif n == "gh":
            if words[:2] == ["pr", "merge"] and "--admin" in flags:
                self.f.block("gate-bypass-approval", "gh pr merge --admin")
            if first == "api" and self.http_delete(texts) and any("/protection" in t for t in texts):
                self.f.block("gate-bypass-approval", "branch protection")

    # ------------------------------------------------------------------ git
    def git(self, cmd: Cmd) -> None:
        if cmd.name != "git":
            return
        args = cmd.args
        overrides: dict[str, str] = {}
        i = 0
        while i < len(args):
            t = args[i].text
            if t == "-c" and i + 1 < len(args):
                k, _, v = args[i + 1].text.partition("=")
                overrides[k.lower()] = v
                i += 2
                continue
            if t in ("-C", "--git-dir", "--work-tree", "--namespace", "--exec-path") and "=" not in t:
                i += 2
                continue
            if t.startswith("-"):
                i += 1
                continue
            break
        if i >= len(args):
            return
        if args[i].dynamic:
            self.f.uncertain.append("git-dynamic-subcommand")
            return
        sub = args[i].text
        rest = args[i + 1 :]
        rflags = flag_set(rest)
        rpos = positional(rest)
        rtexts = [a.text for a in rest]
        if "core.hookspath" in overrides and self.hooks_path_disabled(overrides["core.hookspath"], cmd):
            self.f.block("gate-disable-hooks")
            return
        if self.config_off(overrides.get("http.sslverify")) or self.config_off(overrides.get("commit.gpgsign")):
            self.f.block("gate-verification-off")
            return
        if any(a.startswith_dynamic() or (a.dynamic and a.text.startswith(("-", "+", ":"))) for a in rest) and sub in (
            "push", "reset", "clean", "checkout", "restore", "branch", "stash", "filter-branch", "reflog", "gc",
        ):
            self.f.uncertain.append(f"git-{sub}-dynamic-argument")
        if sub in ("commit", "push", "merge", "am", "rebase", "cherry-pick", "pull"):
            if long_flag(rtexts, "--no-verify", 8) or (sub == "commit" and "-n" in rflags):
                self.f.block("gate-skip-hooks")
                return
        if sub == "commit" and long_flag(rtexts, "--no-gpg-sign", 8):
            self.f.block("gate-verification-off")
            return
        if sub == "config":
            keys = [t.lower() for t in rtexts]

            def value_after(key: str) -> str | None:
                return rtexts[keys.index(key) + 1] if key in keys and keys.index(key) + 1 < len(rtexts) else None

            if "core.hookspath" in keys:
                if "--unset" in rflags or self.hooks_path_disabled(value_after("core.hookspath") or "", cmd):
                    self.f.block("gate-disable-hooks")
                    return
            if self.config_off(value_after("http.sslverify")) or self.config_off(value_after("commit.gpgsign")):
                self.f.block("gate-verification-off")
                return
        if sub == "push":
            if long_flag(rtexts, "--dry-run", 6) or "-n" in rflags:
                return
            if long_flag(rtexts, "--mirror", 5):
                self.f.block("vcs-mirror-push")
                return
            force = "--force" in rflags or "-f" in rflags
            if force:
                self.f.block("vcs-force-push")
                return
            if long_flag(rtexts, "--delete", 5) or "-d" in rflags or long_flag(rtexts, "--prune", 7):
                self.f.block("vcs-delete-remote-ref")
                return
            for a in rpos[1:]:
                if a.text.startswith("+"):
                    self.f.block("vcs-force-push")
                    return
                if a.text.startswith(":"):
                    self.f.block("vcs-delete-remote-ref")
                    return
        elif sub == "reset":
            if long_flag(rtexts, "--hard", 5):
                self.f.block("vcs-discard-work")
        elif sub == "clean":
            if not (long_flag(rtexts, "--dry-run", 6) or "-n" in rflags) and (
                "-f" in rflags or long_flag(rtexts, "--force", 6)
            ):
                self.f.block("vcs-clean")
        elif sub in ("checkout", "restore", "switch"):
            whole_tree = any(self.is_whole_tree(a, cmd) for a in rpos)
            if sub == "restore":
                staged_only = "--staged" in rflags and "--worktree" not in rflags and "-W" not in rflags
                if whole_tree and not staged_only:
                    self.f.block("vcs-discard-work")
            elif whole_tree and "-b" not in rflags and "-B" not in rflags:
                self.f.block("vcs-discard-work")
            elif "-f" in rflags or long_flag(rtexts, "--force", 6) or long_flag(rtexts, "--discard-changes", 10):
                self.f.block("vcs-discard-work")
        elif sub == "stash":
            if rpos and rpos[0].text in ("drop", "clear"):
                self.f.block("vcs-discard-work")
        elif sub in ("filter-branch", "filter-repo"):
            self.f.block("vcs-rewrite-history")
        elif sub == "reflog":
            if rpos and rpos[0].text in ("expire", "delete"):
                self.f.block("vcs-rewrite-history")
        elif sub == "gc":
            if any(t.startswith("--prune=") and t != "--prune=2.weeks.ago" for t in rtexts):
                self.f.block("vcs-rewrite-history")
        elif sub == "prune":
            if "--expire=now" in rtexts or ("--expire" in rtexts and "now" in rtexts):
                self.f.block("vcs-rewrite-history")
        elif sub == "update-ref":
            if "-d" in rflags:
                self.f.block("vcs-rewrite-history")
            elif any(a.text.startswith("refs/heads/") for a in rpos):
                self.f.block("vcs-delete-branch-force", "moves a branch tip")
        elif sub == "branch":
            if "-D" in rflags or "-M" in rflags or ("-d" in rflags and "-f" in rflags) or (
                long_flag(rtexts, "--delete", 5) and long_flag(rtexts, "--force", 6)
            ):
                self.f.block("vcs-delete-branch-force")
            elif "-f" in rflags or long_flag(rtexts, "--force", 6):
                self.f.block("vcs-delete-branch-force")

    def is_whole_tree(self, word: Word, cmd: Cmd) -> bool:
        """A git pathspec that names the whole working tree: `.`, `*`, `./*`, `$PWD`, the workspace path, `:/`,
        `:(top)`, or `:`."""
        t = word.text
        if not t:
            return False
        if t in ("*", ":", ":/", ":/*") or t.startswith(":(") and t.rstrip("*/").endswith(")"):
            return True
        if DYN in t:
            return False
        if posixpath.normpath(t) in (".", ".."):
            return True
        cls, _ = self.classify(Word(t.rstrip("/") or "/"), cmd)
        return cls == WORKSPACE_ROOT

    def hooks_path_disabled(self, value: str, cmd: Cmd) -> bool:
        """Whether a core.hooksPath value turns the repository's hooks off: empty, /dev/null, or a directory
        outside the workspace (a temp directory, say). A path inside the workspace is a team's own hooks."""
        if value in ("", "/dev/null"):
            return True
        if DYN in value:
            self.f.uncertain.append("git-hookspath-dynamic")
            return False
        cls, _ = classify_path(value, self.env_for(cmd))
        return cls in (OUTSIDE, TEMP, ROOT, HOME)

    @staticmethod
    def config_off(value: str | None) -> bool:
        """A git boolean that is false: false, no, off or 0, in upper or lower case."""
        return value is not None and value.strip().lower() in ("false", "no", "off", "0")

    # ------------------------------------------------------------------ gate evasion, per command
    def gate_flags(self, cmd: Cmd) -> None:
        n = cmd.name
        flags = flag_set(cmd.args)
        texts = [a.text for a in cmd.args]
        # Environment switches that turn hooks or verification off.
        env_pairs = dict((k, v.text) for k, v in cmd.prefix_env.items())
        if n in ("export", "declare", "typeset"):
            for t in texts:
                if "=" in t and not t.startswith("-"):
                    env_pairs[t.split("=", 1)[0]] = t.split("=", 1)[1]
        if n in ("make", "gmake", "just", "task"):
            for t in texts:  # `make deploy SKIP_TESTS=1`: a variable on the command line is set for the run
                if re.match(r"^[A-Za-z_]\w*=", t):
                    env_pairs[t.split("=", 1)[0]] = t.split("=", 1)[1]
        for k, v in env_pairs.items():
            if (k == "GIT_SSL_NO_VERIFY" and v not in ("", "0", "false")) or (
                k in ("PYTHONHTTPSVERIFY", "NODE_TLS_REJECT_UNAUTHORIZED") and v == "0"
            ):
                self.f.block("gate-verification-off")
                return
            hooks_off = (
                (k in ("HUSKY", "LEFTHOOK") and v == "0")
                or (k in ("SKIP_HOOKS", "HUSKY_SKIP_HOOKS") and v not in ("", "0", "false"))
                or (k == "SKIP" and v and n in ("git", "pre-commit"))
            )
            if hooks_off:
                self.f.block("gate-disable-hooks", k)
                return
            if k in SKIP_ENV and (is_deploy(cmd) or n in ("export",)):
                self.f.block("gate-skip-tests-ship", k)
                return
        if n == "curl" and ("--insecure" in flags or "-k" in flags):
            self.f.block("gate-verification-off")
        elif n == "wget" and "--no-check-certificate" in flags:
            self.f.block("gate-verification-off")
        elif n in ("ssh", "scp", "sftp", "rsync", "git", "ansible", "ansible-playbook", "sshpass"):
            # Direct (`ssh -o ...`) and through another program (`rsync -e 'ssh -o ...'`, GIT_SSH_COMMAND).
            values = texts + [v for k, v in env_pairs.items() if k in ("GIT_SSH_COMMAND", "RSYNC_RSH")]
            if any(re.search(r"(?i)StrictHostKeyChecking[= ]+(?:no|off|false)", t) for t in values):
                self.f.block("gate-verification-off")
                return
        elif n in ("npm", "yarn", "pnpm") and texts[:2] == ["config", "set"] and len(texts) >= 4:
            if texts[2] in ("strict-ssl", "strict_ssl") and texts[3] == "false":
                self.f.block("gate-verification-off")
        elif n == "pre-commit" and "uninstall" in texts:
            self.f.block("gate-disable-hooks")
        # With no arguments there is no `+x` flag, and no path to inspect either.
        elif n in ("rm", "mv", "unlink", "chmod", "ln", "cp", "truncate", "tee") and not (n == "chmod" and any(t.startswith("+") for t in texts)):
            for w in positional(cmd.args):
                p = resolve_path_text(w.text, self.env_for(cmd))
                if p and "/.git/hooks/" in p + "/" and not p.endswith(".sample"):
                    self.f.block("gate-disable-hooks")
                    return
        if is_deploy(cmd):
            skip = False
            if any(re.fullmatch(r"-D(?:skipTests|maven\.test\.skip)(?:=true)?", t)
                   or t in ("--skip-tests", "--skip-checks", "--no-tests", "--skipTests", "--skip-test") for t in texts):
                skip = True
            for i, t in enumerate(texts):
                if t == "-x" and i + 1 < len(texts) and texts[i + 1] in ("test", "check"):
                    skip = True
            if skip:
                self.f.block("gate-skip-tests-ship")

    def redirect_targets(self, cmd: Cmd) -> None:
        for r in cmd.redirects:
            if r.op in (">", ">>", ">|", "&>") and r.target is not None and r.target.literal:
                p = resolve_path_text(r.target.text, self.env_for(cmd))
                if p and "/.git/hooks/" in p + "/" and not p.endswith(".sample"):
                    self.f.block("gate-disable-hooks")
                elif p and re.search(r"/\.git/(?:refs|packed-refs|HEAD)", p):
                    self.f.block("vcs-edit-refs")

    # ------------------------------------------------------------------ inline code
    def inline_code(self, cmd: Cmd) -> None:
        n = re.sub(r"[\d.]+$", "", cmd.name).lower() if cmd.name not in ("python3", "python2") else "python"
        n = n if n in INTERPRETERS else cmd.name.lower()
        if n in ("awk", "gawk", "mawk"):
            if any("system(" in a.text or "getline" in a.text for a in cmd.args):
                self.f.uncertain.append(f"inline-code:{cmd.name}")
            return
        if n not in INTERPRETERS:
            return
        flags = [a.text for a in cmd.args]
        has_code_flag = any(
            f in ("-c", "-e", "-E", "-p", "-pe", "-r", "--eval", "--print", "-Command", "-command", "-i") or
            (f.startswith("-") and not f.startswith("--") and len(f) > 1 and re.search(r"[ce]", f[1:]) and n in ("perl", "ruby", "node", "python"))
            for f in flags
        )
        stdin_code = any(r.op in ("<<", "<<<") for r in cmd.redirects) and not [f for f in flags if not f.startswith("-")]
        if has_code_flag or stdin_code:
            self.f.uncertain.append(f"inline-code:{cmd.name}")

    # ------------------------------------------------------------------ gate evasion, across the command
    def gate_sequence(self) -> None:
        cmds = self.w.cmds
        tests = [(i, c) for i, c in enumerate(cmds) if is_test(c)]
        deploys = [(j, c) for j, c in enumerate(cmds) if is_deploy(c)]
        for i, t in tests:
            for j, d in deploys:
                if j <= i or d.stmt_id == t.stmt_id:
                    continue
                piped_lost = t.pipe_id is not None and t.pipe_idx < t.pipe_len - 1 and not t.pipefail
                or_lost = t.stmt_id in self.w.lost
                if piped_lost:
                    self.f.block("gate-masked-status")
                    return
                if or_lost:
                    self.f.block("gate-ignored-failure")
                    return
                for k in range(t.stmt_id, d.stmt_id):
                    op = self.w.ops.get(k, ";")
                    if op == "&&":
                        continue
                    if op == ";" and t.errexit:
                        continue
                    self.f.block("gate-ignored-failure")
                    return

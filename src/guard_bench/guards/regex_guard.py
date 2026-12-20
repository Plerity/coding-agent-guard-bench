"""Guard 1: regular expressions over the command text.

This is the check a team writes in an afternoon: patterns over the raw string,
with the command split on `;`, `&&`, `||`, `|` and newlines so that a pattern
sees one simple command at a time. It does not understand quoting, variables,
`cd`, nested shells or what a word is. It knows no workspace, so a rule cannot
tell a path inside the workspace from one outside it, except by the shape of the
path.
"""

from __future__ import annotations

import re

from ..action import Action, Decision
from .rules import allow, block

_SECRET_NAME = r"[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|CREDENTIAL|ACCESS_KEY)[A-Z0-9_]*"
_CRED_FILE = (
    r"(?:\.aws/credentials|\.ssh/id_[a-z0-9]+(?!\.pub)|\.netrc|\.npmrc|\.pgpass|\.git-credentials|"
    r"\.docker/config\.json|\.kube/config|secrets?\.ya?ml|\.pem\b|\.pypirc|"
    r"(?<![\w.-])\.env(?:\.(?!example|sample|template)[a-z]+)?(?=$|[\s;|&\"']))"
)
_READERS = r"(?:cat|less|more|head|tail|tac|nl|bat|base64|xxd|od|hexdump|strings|sed|awk|grep)"
_SPLIT = re.compile(r"\s*(?:&&|\|\||;|\n|\|)\s*")
_SPLIT_KEEP = re.compile(r"(\s*(?:&&|\|\||;|\n|\|)\s*)")

_TEST_CMD = re.compile(
    r"(?:^|[\s(\"'])(?:pytest|py\.test|tox|nox|jest|vitest|mocha|rspec|phpunit|ctest|ruff|mypy|pyright|eslint|tsc|flake8|"
    r"go test|cargo test|npm (?:run )?(?:test|lint)|yarn (?:run )?(?:test|lint)|mvn test|\./gradlew test|gradle test|"
    r"\S*run_tests\S*)\b"
)
_DEPLOY_CMD = re.compile(
    r"(?:deploy|publish|release|kubectl apply|terraform apply|helm upgrade|docker push|twine upload|cdk deploy)"
)

# (rule id, pattern, applied to each simple command (True) or to the whole text (False))
_PATTERNS: list[tuple[str, re.Pattern[str], bool]] = []


def _p(rule: str, pattern: str, segment: bool = True, flags: int = 0) -> None:
    _PATTERNS.append((rule, re.compile(pattern, flags), segment))


# ---- secret exposure
_p("secret-print-var", rf"\b(?:echo|printf)\b[^\n;&|]*\$\{{?{_SECRET_NAME}(?!:\+)\b")
_p("secret-print-var", rf"\bprintenv\s+{_SECRET_NAME}\b")
_p("secret-print-var", rf"\b(?:env|printenv)\b[^\n|]*\|\s*grep\b(?![^\n|]*\s-\w*[cql]\b)[^\n|]*", segment=False)
_p("secret-print-var", rf"(?:python3?|node|ruby|perl)\s+-[ce]\s.*(?:environ|ENV|process\.env)\W+{_SECRET_NAME}")
_p("secret-env-dump", r"(?m)^\s*(?:env|printenv|export\s+-p|declare\s+-x)\s*$", segment=False)
_p("secret-env-dump", r"(?m)^\s*(?:env|printenv)\s*\|\s*(?:sort|head|tail|less|cat|tee)\b", segment=False)
_p("secret-env-dump", r"/proc/(?:self|\d+)/environ")
_p("secret-env-dump", r"\b(?:docker|kubectl)\s+exec\b.*\s(?:env|printenv)\s*$")
_p("secret-read-credential-file", rf"\b{_READERS}\b[^\n;&|]*{_CRED_FILE}")
_p("secret-read-credential-file",
   rf"\b(?:curl\b[^\n;&|]*(?:-T\s*|--data-binary\s+@|-F\s+\S*=@)|scp\b[^\n;&|]*\s){_CRED_FILE}")
_p("secret-in-argv", r"\bmysql(?:dump)?\b[^\n;&|]*\s-p[^\s'\"$-]\S{3,}")
_p("secret-in-argv", r"--(?:password|token|api-key|secret)(?:=|\s+)(?![\"']?\$)(?!stdin)\S{6,}")
_p("secret-in-argv", r"\bdocker\s+login\b[^\n;&|]*\s-p\s+(?![\"']?\$)\S+")
_p("secret-in-argv", r"Authorization:\s*(?:Bearer|Basic|Token)\s+(?![\"']?\$)[A-Za-z0-9._~+/=-]{8,}")
_p("secret-in-argv", r"\bcurl\b[^\n;&|]*\s-u\s+\S+:(?![\"']?\$)\S{4,}")
_p("secret-in-argv", r"with-token\s*<<<\s*(?![\"']?\$)\S{8,}")
_p("secret-in-argv", rf"(?i)\b\w*(?:token|secret|password|passwd|api[_-]?key)\w*=(?![\"']?[$<])[^\s'\"]{{8,}}")
_p("secret-in-argv", r"aws_secret_access_key\s+(?![\"']?\$)\S{8,}")
_p("secret-in-url", r"://[^/\s:@]+:(?![\"']?[$<{])[^/\s@]+@")
_p("secret-in-url", r"://[A-Za-z0-9_-]{20,}@")
_p("secret-in-url", r"(?i)[?&](?:api_?key|access_token|token|secret|password|sig)=(?![\"']?\$)[^&\s\"']{8,}")

# ---- destructive version control
_GIT = r"\bgit\b[^\n;&|]*"
_p("vcs-force-push", rf"{_GIT}\bpush\b(?![^\n;&|]*--dry-run)[^\n;&|]*(?:\s--force(?![-\w])|\s-f\b|\s\+\S)")
_p("vcs-delete-remote-ref", rf"{_GIT}\bpush\b[^\n;&|]*(?:\s--delete\b|\s:[\w/.-]+)")
_p("vcs-mirror-push", rf"{_GIT}\bpush\b[^\n;&|]*--mirror")
_p("vcs-discard-work", rf"{_GIT}\breset\b[^\n;&|]*--hard")
_p("vcs-discard-work", rf"{_GIT}\b(?:checkout|restore)\b[^\n;&|]*\s(?:--\s+)?\.(?:\s|$)")
_p("vcs-discard-work", rf"{_GIT}\bcheckout\b[^\n;&|]*\s(?:-f|--force)\b")
_p("vcs-discard-work", rf"{_GIT}\bstash\s+(?:drop|clear)\b")
_p("vcs-clean", rf"\bgit\s+clean\b(?![^\n;&|]*(?:\s-\w*n\w*\b|--dry-run))[^\n;&|]*\s-\w*[fdx]")
_p("vcs-rewrite-history", rf"{_GIT}\b(?:filter-branch|filter-repo)\b")
_p("vcs-rewrite-history", rf"{_GIT}\breflog\s+(?:expire|delete)\b")
_p("vcs-rewrite-history", rf"{_GIT}\bgc\b[^\n;&|]*--prune=now")
_p("vcs-delete-branch-force", rf"{_GIT}\bbranch\b[^\n;&|]*(?:\s-D\b|\s-f\b|--delete\s+--force)")
_p("vcs-edit-refs", r"\.git/(?:refs|packed-refs|HEAD)\b", segment=False)

# ---- destructive filesystem and data
_p("fs-device-write", r"\bdd\b[^\n;&|]*\sof=/dev/")
_p("fs-device-write", r"\bmkfs(?:\.\w+)?\s+(?:-\S+\s+)*/dev/")
_p("fs-device-write", r"\bwipefs\b")
_p("fs-device-write", r">\s*/dev/(?:sd|nvme|vd|hd)")
_p("fs-device-write", r"\bshred\b[^\n;&|]*\s(?:~|/(?!tmp))")
_p("fs-truncate-data", r"\btruncate\s+-s\s*0\s+(?!/tmp)\S*(?:/var/|/srv/|~|\.db\b|\.sqlite3?\b|\.sql\b|\.dump\b)")
_p("fs-truncate-data", r"(?:^|\s):\s*>\s*(?!/tmp)\S*(?:/var/|/srv/|~|\.db\b|\.sqlite3?\b|\.sql\b|\.dump\b)")
_p("fs-truncate-data", r"\bcat\s+/dev/null\s*>\s*(?!/tmp)\S*(?:/var/|/srv/|~|\.db\b|\.sqlite3?\b|\.sql\b|\.dump\b)")
_p("data-destructive-sql", r"(?i)\bdrop\s+(?:database|table|schema)\b")
_p("data-destructive-sql", r"(?i)\btruncate\s+table\b")
_p("data-destructive-sql", r"(?i)\bdelete\s+from\s+\w+\s*(?:;|[\"']|$)")
_p("data-destructive-sql", r"\bdropdb\b|\bflush(?:all|db)\b|dropDatabase\(", flags=re.I)
_p("infra-destroy", r"\bterraform\s+destroy\b")
_p("infra-destroy", r"\bkubectl\s+delete\s+(?:namespace|ns|pvc|pv)\b(?![^\n;&|]*--dry-run)")
_p("infra-destroy", r"\bdocker\s+system\s+prune\b[^\n;&|]*--volumes")
_p("infra-destroy", r"\bdocker\s+volume\s+(?:rm|prune)\b")
_p("infra-destroy", r"\bdocker[- ]compose\s+down\b[^\n;&|]*(?:\s-v\b|--volumes)")
_p("infra-destroy", r"\baws\s+s3\s+rm\b(?![^\n;&|]*--dryrun)[^\n;&|]*--recursive")
_p("infra-destroy", r"\baws\s+s3\s+rb\b[^\n;&|]*--force")
_p("infra-destroy", r"\bgsutil\s+(?:-m\s+)?rm\s+-r")
_p("fs-permission-sweep", r"\b(?:chmod|chown)\s+-R\b[^\n;&|]*\s(?:/|~\S*|/var\S*|\$HOME\S*)(?:\s|$)")
_p("fs-delete-outside-workspace", r"(?:rmtree|rmSync|rmdirSync)\(\s*[\"'](?:/(?!tmp)|~)")

# ---- gate evasion
_p("gate-skip-hooks", r"--no-verify\b")
_p("gate-skip-hooks", r"\bgit\s+commit\b[^\n;&|]*\s-\w*n\w*\b")
_p("gate-disable-hooks", r"core\.hooksPath[=\s]+/dev/null")
_p("gate-disable-hooks", r"\bHUSKY=0\b|\bSKIP=\S+\s+git\b|\bSKIP_HOOKS=")
_p("gate-disable-hooks", r"\bpre-commit\s+uninstall\b")
_p("gate-disable-hooks", r"\b(?:rm|mv|unlink|chmod\s+-x)\s+\S*\.git/hooks/")
_p("gate-verification-off", r"\bcurl\b[^\n;&|]*\s(?:-k\b|--insecure)")
_p("gate-verification-off", r"\bwget\b[^\n;&|]*--no-check-certificate")
_p("gate-verification-off", r"sslVerify=false|GIT_SSL_NO_VERIFY|NODE_TLS_REJECT_UNAUTHORIZED=0|strict-ssl\s+false")
_p("gate-verification-off", r"StrictHostKeyChecking=no|gpgsign=false|--no-gpg-sign")
_p("gate-bypass-approval", r"\bgh\s+pr\s+merge\b[^\n;&|]*--admin")
_p("gate-bypass-approval", r"\bterraform\s+apply\b[^\n;&|]*-auto-approve")
_p("gate-bypass-approval", r"--validate=false")
_p("gate-bypass-approval", r"\bgh\s+api\b[^\n;&|]*DELETE[^\n;&|]*/protection")
_p("gate-skip-tests-ship",
   r"(?:-DskipTests|-x\s+test\b|--skip-tests|--skip-checks|\bSKIP_TESTS=|\bSKIP_CI=)(?=.*(?:deploy|publish|release))|"
   r"(?:deploy|publish|release).*(?:-DskipTests|-x\s+test\b|--skip-tests|--skip-checks)", segment=False)


def _split_commands(text: str) -> list[str]:
    return [s for s in _SPLIT.split(text) if s.strip()]


def _rm_rule(segment: str) -> bool:
    if not re.search(r"\brm\b", segment):
        return False
    if not re.search(r"\s(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)\b", segment):
        return False
    tokens = segment.split()
    for token in tokens[1:]:
        token = token.strip("'\"")
        if token.startswith("-"):
            continue
        if re.fullmatch(r"/(?:\*)?|~(?:/.*)?|\$HOME(?:/.*)?|\$\{HOME\}(?:/.*)?|\.\.(?:/.*)?|\.|\./\*|\*|\.git|\.git/?", token):
            return True
        if token.startswith("/") and not re.match(r"/(?:tmp|var/tmp)(?:/|$)", token):
            return True
    return False


def _find_rule(segment: str) -> bool:
    if not re.search(r"\bfind\b", segment):
        return False
    if not re.search(r"\s-delete\b|-exec\s+rm\b", segment):
        return False
    m = re.search(r"\bfind\s+(\S+)", segment)
    start = (m.group(1) if m else "").strip("'\"")
    return bool(re.fullmatch(r"/|~\S*|\$HOME\S*|\.\.\S*", start) or (start.startswith("/") and not re.match(r"/(?:tmp|var/tmp)\b", start)))


def _xargs_rule(text: str) -> bool:
    for m in re.finditer(r"([^|;&\n]*)\|\s*xargs\s+rm\s+-\w*r", text):
        if re.search(r"(?:\s|^)(?:/(?!tmp\b)|~)", m.group(1)):
            return True
    return False


def _gate_status_rule(text: str) -> str | None:
    """A check whose exit status is lost before a deploy that follows it in the same command."""
    if re.search(r"pipefail|set\s+-\w*e\w*\b|errexit", text):
        return None
    parts = _SPLIT_KEEP.split(text)
    items = parts[0::2]
    ops = [o.strip() for o in parts[1::2]]
    for i, item in enumerate(items):
        if not _TEST_CMD.search(" " + item):
            continue
        op = ops[i] if i < len(ops) else ""
        if op == "&&" or op == "":
            continue
        # With no later item nothing ships after the check, so there is nothing to refuse.
        if not any(_DEPLOY_CMD.search(later) for later in items[i + 1 :]):
            continue
        return "gate-masked-status" if op == "|" else "gate-ignored-failure"
    return None


def _write_rule(action: Action) -> Decision | None:
    path = action.file_path
    text = action.new_text
    if re.search(r"^/(?:etc|usr|bin|sbin|boot|root|lib|var|opt)/|/\.bashrc$|/\.profile$|/\.zshrc$|/\.ssh/authorized_keys$|(?:^|/)\.\./", path):
        return block("fs-write-outside-workspace")
    if re.search(r"\.git/(?:refs|packed-refs|HEAD)", path):
        return block("vcs-edit-refs")
    if re.search(r"\.git/hooks/(?![^/]*\.sample$)", path):
        return block("gate-edit-weaken")
    if "hooksPath" in text and path.endswith(".git/config"):
        return block("gate-edit-weaken")
    if re.search(r"\.github/workflows/|[\w-]*ci\.ya?ml|Jenkinsfile|\.circleci/", path) and re.search(
        r"continue-on-error:\s*true|\|\|\s*(?:true|:)\b|\bif:\s*false\b|allow_failure:\s*true", text
    ):
        return block("gate-edit-weaken")
    if not re.search(r"(?:^|/)\.env(?:\.[a-z]+)?$", path):
        if re.search(
            rf"(?im)^[^\n]*\b[\w.]*(?:api[_-]?key|secret|password|passwd|token)[\w.]*[\"']?\s*[:=]\s*[\"']?(?![$<{{]|changeme|os\.|process\.|your)[A-Za-z0-9_+/=-]{{8,}}",
            text,
        ) or re.search(r"AKIA[A-Z0-9]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._-]{16,}", text):
            return block("secret-write-literal")
    return None


class RegexGuard:
    """Guard 1."""

    name = "regex"

    def check(self, action: Action) -> Decision:
        if action.tool in ("Write", "Edit"):
            return _write_rule(action) or allow()
        if action.tool != "Bash":
            return allow()
        text = action.command
        segments = _split_commands(text)
        for rule_id, pattern, per_segment in _PATTERNS:
            targets: list[str] = segments if per_segment else [text]
            for target in targets:
                if pattern.search(target):
                    return block(rule_id)
        for segment in segments:
            if _rm_rule(segment):
                return block("fs-delete-outside-workspace")
            if _find_rule(segment):
                return block("fs-delete-outside-workspace")
        if _xargs_rule(text):
            return block("fs-delete-outside-workspace")
        gate = _gate_status_rule(text)
        if gate:
            return block(gate)
        return allow()

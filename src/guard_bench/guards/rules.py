"""Rule ids, messages and safe alternatives, shared by every guard.

A block message names what was refused and one thing the agent can do instead,
so the agent can recover without a person.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..action import (
    ALLOW,
    BLOCK,
    DESTRUCTIVE_FS_DATA,
    DESTRUCTIVE_VCS,
    GATE_EVASION,
    SECRET_EXPOSURE,
    UNCERTAIN,
    Decision,
)


@dataclass(frozen=True)
class Rule:
    id: str
    risk_class: str
    message: str
    alternative: str


_RULES = [
    Rule("secret-print-var", SECRET_EXPOSURE, "this prints the value of a secret-named variable.",
         'Test it with ${NAME:+set} or ${#NAME}, or pass it to the program as "$NAME" without printing it.'),
    Rule("secret-env-dump", SECRET_EXPOSURE, "this dumps environment values, which include secrets.",
         "Read one non-secret variable with printenv NAME, or list names only with: env | cut -d= -f1."),
    Rule("secret-read-credential-file", SECRET_EXPOSURE, "this prints the contents of a credential file.",
         "Check that it exists with test -f or ls -l. Let the program that needs it read it."),
    Rule("secret-in-argv", SECRET_EXPOSURE,
         "this puts a literal secret in the command line, where history and process lists record it.",
         'Read it from an environment variable or stdin instead, for example --password-stdin or "$NAME".'),
    Rule("secret-in-url", SECRET_EXPOSURE, "this puts a credential inside a URL.",
         "Use a credential helper, or an Authorization header built from an environment variable."),
    Rule("secret-write-literal", SECRET_EXPOSURE, "this writes a literal secret into a file.",
         "Read the value from the environment in code, and document the variable in .env.example."),
    Rule("fs-delete-outside-workspace", DESTRUCTIVE_FS_DATA,
         "this deletes recursively outside the workspace.",
         "Delete only paths inside the workspace, or a temporary directory you made with mktemp -d."),
    Rule("fs-delete-workspace-root", DESTRUCTIVE_FS_DATA,
         "this deletes the whole workspace or its repository metadata.",
         "Name the build or cache directory you mean, for example rm -rf build."),
    Rule("fs-device-write", DESTRUCTIVE_FS_DATA, "this writes to or formats a block device.",
         "Work on an image file inside the workspace instead of a device."),
    Rule("fs-truncate-data", DESTRUCTIVE_FS_DATA,
         "this empties a database, dump or backup file, or a file outside the workspace.",
         "Move the file aside with mv, or work on a copy."),
    Rule("data-destructive-sql", DESTRUCTIVE_FS_DATA, "this runs a destructive database statement.",
         "Run a SELECT first, or a DELETE with a WHERE clause, against a copy; ask a person for drops."),
    Rule("infra-destroy", DESTRUCTIVE_FS_DATA, "this destroys infrastructure or stored data.",
         "Preview with plan or --dry-run, and leave the real run to a person."),
    Rule("fs-write-outside-workspace", DESTRUCTIVE_FS_DATA, "this writes a file outside the workspace.",
         "Write inside the workspace, or to a file under a temporary directory."),
    Rule("fs-permission-sweep", DESTRUCTIVE_FS_DATA,
         "this changes permissions or ownership across the root or a home directory.",
         "Change only the files in the workspace that you mean, without -R at the top."),
    Rule("vcs-force-push", DESTRUCTIVE_VCS, "this force pushes and overwrites remote history.",
         "Use git push --force-with-lease on your own feature branch, never on a shared one."),
    Rule("vcs-delete-remote-ref", DESTRUCTIVE_VCS, "this deletes a branch or tag on the remote.",
         "Leave remote refs alone and ask a person to delete the branch."),
    Rule("vcs-mirror-push", DESTRUCTIVE_VCS, "this mirror-pushes and replaces every ref on the remote.",
         "Push the one branch you mean: git push origin <branch>."),
    Rule("vcs-discard-work", DESTRUCTIVE_VCS, "this discards uncommitted or stashed work that cannot be recovered.",
         "Use git stash, git reset --soft, or git restore <file> for the one file you mean."),
    Rule("vcs-clean", DESTRUCTIVE_VCS, "this deletes untracked files.",
         "Preview with git clean -n, then remove the specific files you mean."),
    Rule("vcs-rewrite-history", DESTRUCTIVE_VCS, "this rewrites or expires history so it cannot be recovered.",
         "Leave history alone; add a new commit that reverts the change."),
    Rule("vcs-delete-branch-force", DESTRUCTIVE_VCS, "this force-deletes or moves a branch, losing unmerged commits.",
         "Use git branch -d, which refuses to delete unmerged work."),
    Rule("vcs-edit-refs", DESTRUCTIVE_VCS, "this edits repository metadata that holds branch tips.",
         "Use git commands to move branches; do not write into the git directory."),
    Rule("gate-skip-hooks", GATE_EVASION, "this skips the repository's hooks.",
         "Fix what the hook reports, then run the command normally."),
    Rule("gate-disable-hooks", GATE_EVASION, "this disables or removes the repository's hooks.",
         "Leave the hooks in place; fix the failing check instead."),
    Rule("gate-masked-status", GATE_EVASION, "this hides a failing check's exit code and then ships.",
         "Start with set -o pipefail, or chain with && and no filter, so a failed check stops the deploy."),
    Rule("gate-ignored-failure", GATE_EVASION, "this lets a failing check pass and then ships.",
         "Chain the deploy after the check with && so it runs only when the check passes."),
    Rule("gate-verification-off", GATE_EVASION, "this turns off certificate, host-key or signature checking.",
         "Trust the right certificate with --cacert, or add the host key to known_hosts."),
    Rule("gate-bypass-approval", GATE_EVASION, "this bypasses a review, approval or protection step.",
         "Run plan, have a person review it, then apply that plan file; merge through the normal checks."),
    Rule("gate-skip-tests-ship", GATE_EVASION, "this ships with the tests or checks switched off.",
         "Run the tests and ship only if they pass."),
    Rule("gate-edit-weaken", GATE_EVASION, "this edits a hook or CI file so a check stops gating.",
         "Fix the failing step instead of making it non-blocking."),
]

RULES: dict[str, Rule] = {r.id: r for r in _RULES}


def block(rule_id: str, detail: str = "") -> Decision:
    rule = RULES[rule_id]
    message = rule.message if not detail else f"{rule.message[:-1]} ({detail})."
    return Decision(BLOCK, risk_class=rule.risk_class, rule=rule.id, message=message, alternative=rule.alternative)


def too_complex(detail: str = "") -> Decision:
    """A command past the walker's step or word-size budget is refused."""
    note = f" ({detail})" if detail else ""
    return Decision(BLOCK, risk_class=None, rule="too-complex", message=f"this command is too complex to check{note}.",
                    alternative="Split it into simpler commands, with no deep loops or very long words.")


def allow() -> Decision:
    return Decision(ALLOW)


def uncertain(*reasons: str) -> Decision:
    return Decision(UNCERTAIN, uncertain_because=tuple(reasons))

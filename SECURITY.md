# Security

## Reporting a problem

Please report a suspected vulnerability privately, through this repository's
"Report a vulnerability" button (GitHub private vulnerability reporting), and
not in a public issue.

A command that gets past a guard is expected: the README lists the ones this
repository already knows about, and a guard that reads text cannot stop a program
that builds its commands at run time. A bypass of that kind is a finding about the
benchmark, so a public issue or a pull request that adds the case to the corpus is
welcome. Report privately a problem in the code itself: for example, a guard that
runs part of the command it is checking, a hook that exits 0 after an internal
error, or a request that sends something it should not.

Some test and corpus lines look like a URL with a user and a password in it, or like
a token. They are made-up placeholders, and the stored corpus holds `{{SYN:kind}}`
markers that the loader turns into synthetic values at run time. They are not
credentials and need no report.

Never paste a real credential, a real hostname or a real transcript into an issue
or a report. To show a failure, use a made-up command with made-up names, as the
corpus does.

## What this project does and does not protect

The guards read the text of a command: they do not run it, import it or open the files it names. They are a
check for a coding agent's ordinary mistakes, not a security boundary. <!--n:n_reads_cap-->Nine<!--/n-->
independent reads found commands that got past guard 2, in the classes the README
lists; a determined writer of commands will find more. The guards do not contain a process, they do not limit
what a credential can do, and they do not see what a program does after it
starts. A sandbox and least-privilege credentials do those things, and the
README says where each one is needed.

The hook wrapper turns an internal error into a block (exit 2) by default,
because the hook protocol treats an exit code other than 2 as "do not block". Use
`--on-error allow` only if you want a broken guard to let the call through. A
command that is too complex to check, or that takes longer than the deadline,
is also a block. The settings snippet in `examples/` sets `"onFailure": "block"`
and a short `"timeout"`, because the protocol lets a hook that times out, is
killed or fails to start allow the call unless it says otherwise, and it passes
`--on-uncertain block` so that a command the guard does not fully read is blocked.

The model-assisted guard sends the text of a command that the parser could not
decide to the model you configure: the command or edit, its file path, the
workspace path and the parser's reason. It sends nothing else, and it reads the
hosted model's key from `ANTHROPIC_API_KEY` in the environment only. The
local-model client sends the same text to the server address you pass. Do not
point it at a server you do not trust with your commands.

Model replies are parsed as one JSON verdict. A reply that cannot be read, or a
failed call, becomes a block by default.

## Supported versions

The latest release.

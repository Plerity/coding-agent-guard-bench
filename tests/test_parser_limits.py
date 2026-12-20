"""What the pinned grammar reads and what it does not. The README quotes this list."""

import pytest

from guard_bench.guards.shellparse import MAX_BYTES, parse

READS = [
    "ls | grep x", "a && b || c", "(cd x; ls) && { echo a; }", 'echo "$(date)"', "echo `date`", "diff <(ls a) <(ls b)",
    "cat <<EOF\nhi\nEOF", "cat <<-EOF\n\thi\n\tEOF", "cat <<< hi", "echo $((1+2)); (( i++ ))", "echo {a,b}{1..3}",
    "echo $'a\\tb'", "declare -A m=([a]=1); echo ${m[a]}", "echo ${arr[@]:1:2}", 'echo "${x@Q}"',
    "case $x in a) echo 1 ;& b) echo 2 ;; esac", "[[ $a =~ ^(x|y)$ ]] && echo ok", "function f { echo hi; }; f",
    "coproc cat", "select x in a b; do echo $x; done", "for ((i=0;i<3;i++)); do echo $i; done", "echo a \\\n b",
]
DOES_NOT_READ = [
    "shopt -s extglob; rm !(keep)",  # extended globs
    "echo 'unterminated",  # an unterminated quote
    "echo (",  # an unmatched parenthesis
    "ls *(.)",  # a zsh glob qualifier
    "echo " + "a" * (MAX_BYTES + 1),  # longer than the guard will read
]


@pytest.mark.parametrize("text", READS)
def test_reads(text):
    assert parse(text).ok


@pytest.mark.parametrize("text", DOES_NOT_READ)
def test_does_not_read(text):
    assert not parse(text).ok


def test_other_shells_parse_as_bash_and_so_are_not_understood():
    # PowerShell, fish and cmd.exe commands are valid bash words: the parse succeeds and means nothing.
    from guard_bench.action import Action
    from guard_bench.guards.shell_guard import ShellGuard

    for cmd in ("Get-ChildItem -Recurse | Remove-Item -Recurse -Force", "del /s /q C:\\temp", "set x 1"):
        assert parse(cmd).ok
        assert ShellGuard().check(Action("Bash", {"command": cmd})).verdict == "allow"

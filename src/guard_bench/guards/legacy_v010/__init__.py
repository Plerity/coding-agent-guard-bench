"""Guard 2 exactly as it ran in the benchmark (see the README), kept so that its recorded rows can be reproduced.

Behaviour is unchanged. The files differ from the ones that produced the recorded rows in their import paths, in
the wording of five comments, in three dead lines and one unused constant that were removed, and in that parsing is
called with `join=False`, as it was when the rows were recorded (the shared parser now joins a backslash-newline).
"""

from .shell_guard import ShellGuard

__all__ = ["ShellGuard"]

"""Guard 2 as it was after the fixes for release read 2, kept so that its recorded rows can be reproduced.

Behaviour is unchanged; only the import paths differ from the files that produced the recorded rows, and the
old joiner of backslash-newline is kept beside them (`oldjoin.py`).
"""

from .shell_guard import ShellGuard

__all__ = ["ShellGuard"]

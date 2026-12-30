"""grep's options, and the variables that change how it reads them."""

import os
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

# With POSIXLY_CORRECT set, the options end at the first other word. GREP_OPTIONS holds
# further options (GNU grep before 3.6). gptme's shell passes neither on from one command
# to the next, so only the command itself can set them.
GREP_VARIABLES = ("POSIXLY_CORRECT", "GREP_OPTIONS")

# The short options of GNU grep. Its undocumented `-X` takes a value and that of BSD grep
# takes none, so it is left out: which words are options is unclear after it.
SHORT_OPTIONS = frozenset("0123456789ABCDEFGHILPRTUVZabcdefhilmnoqrsuvwxyz")
BSD_SHORT_OPTIONS = SHORT_OPTIONS | set("JMOSp")

# GNU grep's long options, all of them: which short forms are unique depends on it.
LONG_OPTIONS = frozenset(
    f"--{name}"
    for name in (
        "after-context basic-regexp before-context binary binary-files byte-offset "
        "color colour context count dereference-recursive devices directories "
        "exclude exclude-dir exclude-from extended-regexp file files-with-matches "
        "files-without-match fixed-regexp fixed-strings group-separator help "
        "ignore-case include initial-tab invert-match label line-buffered "
        "line-number line-regexp max-count no-filename no-group-separator "
        "no-ignore-case no-messages null null-data only-matching perl-regexp quiet "
        "recursive regexp silent text unix-byte-offsets version with-filename "
        "word-regexp"
    ).split()
)
DIRECTORY_ACTIONS = frozenset({"read", "recurse", "skip"})
SAME_OPTION = {"--fixed-regexp": "--fixed-strings", "--colour": "--color"}


def _outside_searches(root: Any, readers: Iterable[str]) -> str:
    """The script without its quotes and the literal words given to a reader.

    `grep -r GREP_OPTIONS .` searches for the name, it doesn't set the variable.
    """
    source = root.text or b""
    cuts: list[tuple[int, int]] = []
    pending = [root]
    while pending:
        node = pending.pop()
        pending.extend(node.named_children)
        if node.type != "command":
            continue
        name = node.child_by_field_name("name")
        if name is None or Path((name.text or b"").decode()).name not in readers:
            continue
        cuts.extend(
            (child.start_byte, child.end_byte)
            for child in node.children_by_field_name("argument")
            if not set(b"$`(") & set(child.text or b"")
        )
    kept = bytearray()
    position = root.start_byte
    for start, end in sorted(cuts):
        if start >= position:
            kept += source[position - root.start_byte : start - root.start_byte]
            position = end
    kept += source[position - root.start_byte :]
    return re.sub(r"[\"'\\\n]", "", kept.decode(errors="replace"))


def grep_environment(roots: Iterable[Any], readers: Iterable[str]) -> tuple[bool, bool]:
    """Whether a script may turn POSIX mode on, and whether it may set GREP_OPTIONS.

    `set -a; set -o posix` exports POSIXLY_CORRECT without naming it.
    """
    texts = [_outside_searches(root, readers) for root in roots]
    return (
        "POSIXLY_CORRECT" in os.environ or any("posix" in t.lower() for t in texts),
        any("GREP_OPTIONS" in t for t in texts),
    )

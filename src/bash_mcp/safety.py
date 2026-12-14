"""Command safety classification.

Three classes:
- safe: execute
- dangerous: execute only if caller passes dangerous=true
- reject: always reject (hard floor; cannot be bypassed)

How a command is classified
---------------------------

Two layers, and the strictest verdict wins:

1. **The regex net** (``REJECT_PATTERNS`` / ``DANGEROUS_PATTERNS``): a literal
   match on the raw command string. Cheap, and it catches shapes that do not
   fit a token model (redirections to a device, fork bombs, ...).

2. **The argv net** (``_argv_rules``): the command line is split into simple
   commands, each one tokenised the way a shell would, and the *rules* are
   applied to the resulting argument vectors.

The second layer exists because the first one was easy to step over: the
``rm -rf /`` pattern required the literal ``-rf``, so ``rm -fr /``,
``rm -Rf /`` and ``rm -r -f /`` all sailed through. A rule that depends on
the order or the spelling of a flag is not a floor.

What the floor is, and what it is not
-------------------------------------

The rules below refuse the *destructive operations* this package knows about,
however they are spelled: flag order, long flags, quoting, ``..`` in the
path, and targets that expand at runtime. They also refuse the indirections
that would hide the real command from any inspection: a shell payload behind
``bash -c``, a downloaded script piped into an interpreter, ``sudo``.

They are **not** a sandbox. An agent that can run commands can also write a
script to disk and run it, and that path is deliberately left open because
blocking every interpreter would break the tool's purpose. The real boundary
of this server is the bearer token and the loopback bind; the denylist is the
guard against a confused agent (or a prompt injection) running something
destructive by accident.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from enum import Enum


class Class(str, Enum):
    SAFE = "safe"
    DANGEROUS = "dangerous"
    REJECT = "reject"


# Denylist review history:
#   2026-09-11 (v0.1)  — initial 9 hard + 12 soft patterns
#   2026-09-11 (v0.2)  — no changes
#   2026-09-12 (v0.3)  — no changes (concurrency-only release)
#   2026-09-12 (v0.4)  — quarterly review #1: added 6 hard + 4 soft
#                          (find -delete, find -exec rm, fork bomb variants,
#                           tee /dev/sd*, shred /etc, cat|cp|mv → /dev/sd*,
#                           rsync --delete, apt remove/purge/autoremove,
#                           pip uninstall, npm uninstall -g)
#   2026-09-13 (v0.8)  — no changes (per-project allowlist is config-only,
#                          not a new attack surface)
#   2026-12-13 (v1.0.1) — quarterly review #2: the hard floor was not a
#                          floor. The patterns below matched the raw string,
#                          so `rm -fr /`, `rm -Rf /`, `rm -r -f /`,
#                          `rm --recursive --force /`, `mkfs -t ext4 /dev/sda`,
#                          `mke2fs /dev/sda`, `curl x | sh` and
#                          `find / | xargs rm -rf` all executed. Added the
#                          argv net, moved `sudo` to the hard floor (it is a
#                          way out of the denylist, not an opt-in), and
#                          refused shell payloads and expanded targets.


# Hard denylist — never bypassed even with dangerous=true.
# Applied to the raw command string, case-sensitive.
# Note: no trailing \b or $ — / at end-of-string is valid (rm -rf /).
# The (?!tmp|home|Users) negative lookahead exempts those prefixes.
REJECT_PATTERNS: list[str] = [
    r"\brm\s+-rf?\s+/(?!tmp|home|Users)",             # rm -rf /  (allow /tmp, /home, /Users)
    r"\bdd\s+.*\bof=/dev/(sd|hd|nvme|vd)",            # dd to raw block device
    r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",    # classic fork bomb: :(){ :|:& };:
    r"\bmkfs(\.[a-z0-9]+)?\s+/dev/",                  # format a device
    r">\s*/dev/(sd|hd|nvme|vd)",                     # overwrite raw block device
    r"\bchmod\s+-R\s+[0-7]{3,4}\s+/(?!tmp|home|Users)",
    r"\bcurl\s+.*\|\s*bash\b",                       # curl|sh arbitrary execution
    r"\bwget\s+.*\|\s*bash\b",
    r"\bsudo\s+rm\b",
    # === v0.4 quarterly review additions ===
    r"\bfind\b[^\n]*?\s-delete\b",                   # find ... -delete (recursive wipe)
    r"\bfind\b[^\n]*?\s-exec\s+rm\b",                # find ... -exec rm
    r":\(\)\s*\{[^{}]*\|[^{}]*&[^{}]*\}",         # fork bomb variant: any body with | and & (e.g. :(){ :|& };)
    r"\.\(\)\s*\{\s*\.\s*\|\s*\.\s*&\s*\}\s*;\s*\.",  # fork bomb variant: .(){ .|.& };. (dot function name)
    r"\w+\s*\(\s*\)\s*\{[^{}]*\|\s*\w+\s*&\s*\}",   # fork bomb variant: bomb(){ bomb|bomb& };bomb
    r"\btee\b[^\n]*?\s/dev/(sd|hd|nvme|vd)",          # tee to block device
    r"\bshred\b[^\n]*?\s(/etc/|/var/|/usr/|/boot/|/bin/|/sbin/)",  # shred in protected paths
    r"\bcat\s+/dev/(zero|urandom|random)\s*>\s*/dev/(sd|hd|nvme|vd)",  # cat → block device
    r"\bcp\s+/dev/(zero|urandom|random)\s+/dev/(sd|hd|nvme|vd)",        # cp → block device
    r"\bmv\s+[^\s]+\s+/dev/(sd|hd|nvme|vd)",                            # mv → block device
]

# Soft denylist — caller can bypass with dangerous=true.
# `sudo` is NOT here: it is a way out of the denylist, so it belongs to the
# hard floor (see the argv net).
DANGEROUS_PATTERNS: list[str] = [
    r"\bkill\s+-?9\b",                                # SIGKILL
    r"\bkill\s+-SIGKILL\b",
    r"\bsystemctl\s+(stop|disable|mask)\b",           # stop services
    r"\bgit\s+push\s+.*--force\b",                    # force push
    r"\bgit\s+push\s+-f\b",
    r"\bpip\s+install\b",                             # package install
    r"\bnpm\s+install\s+-g\b",                        # global npm install
    r"\bapt(-get)?\s+install\b",                      # system package install
    r"\bchown\s+-R\b",                                # recursive chown
    r"\bchmod\s+[0-7]{3,4}\s+/(\s|$)",                # chmod on root
    r">\s*/etc/",                                     # overwrite system config
    # === v0.4 quarterly review additions ===
    r"\brsync\b[^\n]*\s--delete\b",                   # rsync --delete (destructive)
    r"\bapt(-get)?\s+(remove|purge|autoremove)\b",    # package removal
    r"\bpip\s+uninstall\b",                           # pip uninstall
    r"\bnpm\s+(uninstall|rm|remove)\s+(-g|--global)\b",  # global npm uninstall (incl. `rm` alias and --global flag)
]


# =====================================================================
# The argv net
# =====================================================================

# Shell interpreters: a payload behind one of these is not inspectable.
_SHELL_INTERPRETERS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "ash", "busybox",
})

# Interpreters that execute what they read from stdin. Piping into one of
# them runs whatever was downloaded.
_PIPE_EXECUTORS = _SHELL_INTERPRETERS | frozenset({
    "python", "python2", "python3", "perl", "ruby", "node", "nodejs", "php",
})

# Tools that format a device. `mke2fs` and `mkswap` are as destructive as
# `mkfs.ext4` and were missing from the list.
_MKFS_TOOLS = re.compile(r"^(mkfs|mke2fs|mkswap|mkdosfs|mkfs\.[a-z0-9]+)$")

# Raw block devices.
_BLOCK_DEVICE = re.compile(r"^/dev/(sd|hd|nvme|vd)")

# Paths the rm/chmod rules leave alone (the same exemptions the regex net
# had, but matched on whole path components instead of a prefix).
_EXEMPT_ROOTS = ("/tmp", "/home", "/Users")

# xargs flags that take a value, so the value is not mistaken for the
# command xargs is going to run.
_XARGS_VALUE_FLAGS = frozenset({
    "-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "-t",
    "--arg-file", "--delimiter", "--eof", "--max-args", "--max-chars",
    "--max-lines", "--max-procs", "--replace",
})

# argv rules are numbered from here so their indices never collide with the
# indices of the regex patterns.
_ARGV_INDEX_BASE = 1000


@dataclass(frozen=True)
class Classification:
    cls: Class
    matched_pattern: str | None
    pattern_index: int | None

    def to_dict(self) -> dict:
        return {
            "class": self.cls.value,
            "matched_pattern": self.matched_pattern,
            "pattern_index": self.pattern_index,
        }


# --- tokenising -------------------------------------------------------

def _split_segments(command: str) -> list[tuple[list[str], str]]:
    """Split a command line into ``(argv, separator_after)`` segments.

    The separator is the operator that ended the segment: ``|`` for a pipe,
    ``;``/``&``/``\\n`` for a sequence, ``>``/``<`` for a redirection.
    Quoting is honoured the way a POSIX shell would, so a quoted ``|`` or
    ``;`` does not split anything.
    """
    segments: list[tuple[list[str], str]] = []
    tokens: list[str] = []
    current: list[str] = []
    quote: str | None = None
    i = 0
    n = len(command)

    def end_token() -> None:
        if current:
            tokens.append("".join(current))
            current.clear()

    def end_segment(sep: str) -> None:
        end_token()
        if tokens:
            segments.append((list(tokens), sep))
            tokens.clear()

    while i < n:
        ch = command[i]
        if quote == "'":
            if ch == "'":
                quote = None
            else:
                current.append(ch)
            i += 1
            continue
        if quote == '"':
            if ch == "\\" and i + 1 < n and command[i + 1] in '"\\$`':
                current.append(command[i + 1])
                i += 2
                continue
            if ch == '"':
                quote = None
            else:
                current.append(ch)
            i += 1
            continue
        # Unquoted.
        if ch == "\\" and i + 1 < n:
            current.append(command[i + 1])
            i += 2
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch in " \t\r":
            end_token()
            i += 1
            continue
        if ch in ";&|\n":
            end_segment(ch)
            i += 1
            continue
        if ch == ">":
            # `->` is an arrow, not a redirection.
            if current and current[-1:] == ["-"]:
                current.append(ch)
                i += 1
                continue
            end_segment(">")
            i += 1
            if i < n and command[i] == ">":
                i += 1
            continue
        if ch == "<":
            end_segment("<")
            i += 1
            continue
        current.append(ch)
        i += 1

    end_segment("")
    return segments


def _basename(token: str) -> str:
    """The bare command name, so `/bin/bash` is recognised as `bash`."""
    return os.path.basename(token.rstrip("/")) or token


def _has_flag(args: list[str], short: str, long: str | None = None) -> bool:
    """True when the argument list carries a flag.

    ``short`` is a single letter. It is found inside a combined short-flag
    group (``-rf``, ``-fr``, ``-Rf``), so the order of the flags does not
    matter. Long options are matched by name.
    """
    for arg in args:
        if arg == "--":
            break
        if arg.startswith("--"):
            if long is not None and arg == long:
                return True
            continue
        if arg.startswith("-") and len(arg) > 1 and short in arg[1:]:
            return True
    return False


def _first_target(args: list[str]) -> str | None:
    """The first non-flag argument: the thing the command acts on."""
    after_separator = False
    for arg in args:
        if after_separator:
            return arg
        if arg == "--":
            after_separator = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def _resolve_target(token: str, home: str, cwd: str | None) -> str | None:
    """Resolve a path argument, or return ``None`` if it cannot be verified.

    ``None`` means "the real target is decided at run time" — a variable, a
    command substitution, a backtick. Those cannot be checked, so the caller
    has to refuse them.
    """
    if not token or token.startswith("-"):
        return None
    text = token
    if text == "~":
        text = home
    elif text.startswith("~/"):
        text = os.path.join(home, text[2:])
    text = text.replace("${HOME}", home).replace("$HOME", home)
    if "$" in text or "`" in text:
        return None
    if not os.path.isabs(text):
        base = cwd or os.getcwd()
        text = os.path.join(base, text)
    return os.path.normpath(text)


def _is_destructive_path(path: str, home: str) -> bool:
    """True when deleting/chmod-ing ``path`` would damage the system.

    ``/tmp``, ``/home`` and ``/Users`` are exempt (they are the scratch and
    the user's own trees), but the exemption is matched on whole path
    components: ``/homex`` is not ``/home``.
    """
    normalised = os.path.normpath(path)
    if normalised == "/":
        return True
    if normalised == os.path.normpath(home):
        return True
    for exempt in _EXEMPT_ROOTS:
        if normalised == exempt or normalised.startswith(exempt + "/"):
            return False
    return normalised.startswith("/")


def _xargs_command(args: list[str]) -> str | None:
    """The command xargs is going to run, if it can be told."""
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg == "--":
            continue
        if arg.startswith("--"):
            name = arg.split("=", 1)[0]
            if "=" not in arg and name in _XARGS_VALUE_FLAGS:
                skip_next = True
            continue
        if arg.startswith("-"):
            if arg in _XARGS_VALUE_FLAGS:
                skip_next = True
            continue
        return _basename(arg)
    return None


# --- the rules --------------------------------------------------------

def _rule_sudo(argv: list[str], home: str, cwd: str | None) -> str | None:
    """`sudo` is the way out of every other rule, so it is never an opt-in."""
    if _basename(argv[0]) == "sudo":
        return "sudo: privilege escalation is not available through this server"
    return None


def _rule_inline_shell(argv: list[str], home: str, cwd: str | None) -> str | None:
    """A shell payload behind an interpreter cannot be inspected.

    ``bash script.sh`` stays allowed: the script is a file on disk. Only the
    inline form (``bash -c '...'``) hides the real command.
    """
    command = _basename(argv[0])
    if command in ("eval", "source", "."):
        return f"{command}: the real command cannot be inspected"
    if command in _SHELL_INTERPRETERS and _has_flag(argv[1:], "c", "--command"):
        return f"{command} -c: the real command cannot be inspected"
    return None


def _rule_rm(argv: list[str], home: str, cwd: str | None) -> str | None:
    """A recursive delete must not be able to reach the system."""
    if _basename(argv[0]) != "rm":
        return None
    args = argv[1:]
    if not _has_flag(args, "r", "--recursive") and not _has_flag(args, "R"):
        return None
    target = _first_target(args)
    if target is None:
        return None
    resolved = _resolve_target(target, home, cwd)
    if resolved is None:
        return "rm: the target expands at run time, so it cannot be checked"
    if _is_destructive_path(resolved, home):
        return f"rm: recursive delete of {resolved}"
    return None


def _rule_find(argv: list[str], home: str, cwd: str | None) -> str | None:
    """`find` is another road to `rm`."""
    if _basename(argv[0]) != "find":
        return None
    args = argv[1:]
    for index, arg in enumerate(args):
        if arg == "-delete":
            return "find -delete: recursive delete"
        if arg in ("-exec", "-execdir"):
            following = args[index + 1] if index + 1 < len(args) else ""
            if _basename(following) == "rm":
                return f"find {arg} rm: recursive delete"
    return None


def _rule_xargs(argv: list[str], home: str, cwd: str | None) -> str | None:
    """`xargs rm` is `rm` with the arguments coming from somewhere else."""
    if _basename(argv[0]) != "xargs":
        return None
    if _xargs_command(argv[1:]) == "rm":
        return "xargs rm: recursive delete"
    return None


def _rule_device_format(argv: list[str], home: str, cwd: str | None) -> str | None:
    """Every tool that formats a device, not just `mkfs.ext4`."""
    if not _MKFS_TOOLS.match(_basename(argv[0])):
        return None
    for arg in argv[1:]:
        if arg.startswith("/dev/"):
            return f"{_basename(argv[0])}: formatting a device"
    return None


def _rule_dd(argv: list[str], home: str, cwd: str | None) -> str | None:
    """`dd of=/dev/sdX` writes over a raw block device."""
    if _basename(argv[0]) != "dd":
        return None
    for arg in argv[1:]:
        if not arg.startswith("of="):
            continue
        value = arg[3:]
        if "$" in value or "`" in value:
            return "dd: the output device expands at run time"
        if _BLOCK_DEVICE.match(os.path.normpath(value)):
            return f"dd: writing to the raw device {value}"
    return None


def _rule_tee(argv: list[str], home: str, cwd: str | None) -> str | None:
    """`tee /dev/sdX` writes over a raw block device."""
    if _basename(argv[0]) != "tee":
        return None
    for arg in argv[1:]:
        if _BLOCK_DEVICE.match(os.path.normpath(arg)):
            return f"tee: writing to the raw device {arg}"
    return None


def _rule_chmod(argv: list[str], home: str, cwd: str | None) -> str | None:
    """A recursive chmod must not be able to reach the system."""
    if _basename(argv[0]) != "chmod":
        return None
    args = argv[1:]
    if not _has_flag(args, "R"):
        return None
    target = _first_target(args)
    if target is None:
        return None
    resolved = _resolve_target(target, home, cwd)
    if resolved is None:
        return "chmod: the target expands at run time, so it cannot be checked"
    if _is_destructive_path(resolved, home):
        return f"chmod: recursive mode change on {resolved}"
    return None


def _rule_awk_system(argv: list[str], home: str, cwd: str | None) -> str | None:
    """`awk 'BEGIN{system(...)}'` runs a command from inside a program."""
    if _basename(argv[0]) != "awk":
        return None
    for arg in argv[1:]:
        if arg.startswith("system(") or "system(" in arg:
            return "awk: the program runs another command"
    return None


# The argv rules, in the order they are evaluated.
_ARGV_RULES = (
    _rule_sudo,
    _rule_inline_shell,
    _rule_rm,
    _rule_find,
    _rule_xargs,
    _rule_device_format,
    _rule_dd,
    _rule_tee,
    _rule_chmod,
    _rule_awk_system,
)


def _argv_verdict(command: str, home: str, cwd: str | None) -> tuple[str | None, int | None]:
    """Apply the argv rules. Returns ``(rule_text, index)`` of the first hit."""
    segments = _split_segments(command)
    for position, (argv, separator) in enumerate(segments):
        if not argv:
            continue
        for offset, rule in enumerate(_ARGV_RULES):
            hit = rule(argv, home, cwd)
            if hit is not None:
                return hit, _ARGV_INDEX_BASE + offset
        # A pipe into an executor runs whatever came down the pipe.
        if separator == "|" and position + 1 < len(segments):
            next_argv = segments[position + 1][0]
            if next_argv and _basename(next_argv[0]) in _PIPE_EXECUTORS:
                return (
                    f"pipe into {_basename(next_argv[0])}: the piped content is executed",
                    _ARGV_INDEX_BASE + len(_ARGV_RULES),
                )
    return None, None


# --- the entry point --------------------------------------------------

def _match(patterns: list[str], command: str) -> tuple[str | None, int | None]:
    for idx, pat in enumerate(patterns):
        if re.search(pat, command):
            return pat, idx
    return None, None


def classify(command: str, cwd: str | None = None) -> Classification:
    """Classify a command string.

    REJECT is checked first (hard floor), then DANGEROUS. Anything else is
    SAFE. The argv rules run with the strictest verdict, so a rule that only
    the tokeniser can see still wins over a regex match.

    Args:
        command: The command line.
        cwd: The directory the command would run in. Used to resolve
            relative paths (``rm -rf ../..``). Optional: when it is not
            given, relative paths are resolved against the server's own
            working directory.
    """
    pat, idx = _match(REJECT_PATTERNS, command)
    if pat is not None:
        return Classification(Class.REJECT, pat, idx)

    rule, rule_index = _argv_verdict(command, os.path.expanduser("~"), cwd)
    if rule is not None:
        return Classification(Class.REJECT, rule, rule_index)

    pat, idx = _match(DANGEROUS_PATTERNS, command)
    if pat is not None:
        return Classification(Class.DANGEROUS, pat, idx)

    return Classification(Class.SAFE, None, None)

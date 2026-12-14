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
#   2026-12-13 (v1.0.2) — quarterly review #3: 27 more live bypasses, all
#                          verified executing before the fix. Command
#                          wrappers (`env rm -fr /`, `timeout 60 rm -fr /`,
#                          `nice`, `nohup`, `stdbuf`, `setsid`, `command`,
#                          `exec`, `flock`, ...) are peeled before the rules
#                          run; `$(...)`/backtick payloads (also inside
#                          double quotes) are classified recursively; a
#                          top-level `cd` is modelled so relative targets
#                          land where the command really runs; EVERY target
#                          of rm/chmod is checked (`rm -fr 777 /` used to
#                          slip past the first-target check); cp/mv/install/
#                          ln onto a block device and quoted `> /dev/sd*`
#                          redirects are refused; `su/doas/pkexec/runuser/
#                          sg` join sudo on the hard floor; `ssh` with a
#                          remote payload is refused; Windows interop
#                          (`*.exe`, `wsl`) is refused outright; power
#                          state (`reboot`, `shutdown`, `init 0/6`,
#                          `systemctl poweroff`) is refused; `crontab -r`
#                          and the user-admin family are SOFT; `||` no
#                          longer counts as a pipe (false positive);
#                          `/home` and `/Users` exact roots are destructive
#                          while `/var/tmp` joins `/tmp` as fully exempt.


# Hard denylist — never bypassed even with dangerous=true.
# Applied to the raw command string, case-sensitive.
# Note: no trailing \b or $ — / at end-of-string is valid (rm -rf /).
# The (?!tmp|home|Users) negative lookahead exempts those prefixes.
REJECT_PATTERNS: list[str] = [
    r"\brm\s+-rf?\s+/(?!tmp|var/tmp|home|Users)",     # rm -rf /  (allow /tmp, /var/tmp, /home, /Users)
    r"\bdd\s+.*\bof=/dev/(sd|hd|nvme|vd)",            # dd to raw block device
    r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",    # classic fork bomb: :(){ :|:& };:
    r"\bmkfs(\.[a-z0-9]+)?\s+/dev/",                  # format a device
    r">\s*/dev/(sd|hd|nvme|vd)",                     # overwrite raw block device
    r"\bchmod\s+-R\s+[0-7]{3,4}\s+/(?!tmp|var/tmp|home|Users)",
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
# had, but matched on whole path components instead of a prefix). Since
# v1.0.2 the EXACT root of `/home` or `/Users` is destructive too — wiping
# every home directory at once is as bad as wiping `/` — while their
# children stay exempt. `/tmp` and `/var/tmp` are fully exempt (they are
# scratch space, and `/var/tmp` is also an allowed cwd root).
_EXEMPT_ROOTS = ("/tmp", "/var/tmp", "/home", "/Users")
_EXEMPT_ROOT_DESTRUCTIVE_SELF = ("/home", "/Users")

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

# =====================================================================
# Wrapper peeling
# =====================================================================
#
# `env rm -fr /` and `timeout 60 rm -fr /` used to sail through: the argv
# rules only looked at the leader of a segment, and these commands put a
# harmless-looking wrapper in front of the destructive one. The table below
# lets the verdict strip the wrapper and inspect the real command.
#
# Each entry is the wrapper name mapped to its "flags that take a separate
# value". Anything else that starts with `-` is treated as a value-less flag
# (with an attached-value form recognised for known value flags: `-o0`).
# A token that is not a flag and not a wrapper value is where the real
# command starts (for `timeout`, `taskset`, `chrt` and `flock` the FIRST
# positional is the wrapper's own — duration, CPU mask, priority, lock file
# — and is skipped once).
#
# Escalation tools (`sudo`, `doas`, `pkexec`, ...) are deliberately NOT in
# this table: they are refused outright by the escalation rule.
_WRAP_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "nohup": frozenset(),
    "setsid": frozenset(),
    "timeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
    "stdbuf": frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}),
    "command": frozenset(),
    "builtin": frozenset(),
    "exec": frozenset({"-a", "--argv0"}),
    "time": frozenset(),
    "ionice": frozenset({"-c", "-n", "-p", "--class", "--classdata", "--pid"}),
    "taskset": frozenset({"-c", "-p", "--cpu-list", "--pid"}),
    "chrt": frozenset({"-p", "--pid"}),
    "flock": frozenset({"-w", "--wait", "-E", "--conflict-exit-code"}),
}

# Wrappers whose FIRST positional is the wrapper's own argument, not the
# command (`timeout 60 cmd`, `taskset 0x1 cmd`, `chrt -r 10 cmd`,
# `flock /tmp/lock cmd`).
_WRAP_LEADING_POSITIONAL = frozenset({"timeout", "taskset", "chrt", "flock"})

# How many wrapper layers to peel before giving up (defensive bound).
_MAX_PEEL_DEPTH = 8

# `env -S` embeds a whole command line in one string — as uninspectable as
# `bash -c`. Caught by the inline-shell rule before peeling.
_SPLIT_STRING_PREFIXES = ("-S", "--split-string")

# Assignment tokens accepted by `env` before the command (`env FOO=1 rm ...`).
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.")

# Windows interop: the WSL user can execute Windows binaries by name, which
# puts arbitrary Windows-side commands outside every rule this module has.
# Refused outright (operator decision, v1.0.2). `wslpath` is a legit WSL
# utility and stays allowed (the match is on the bare name `wsl`).
_WINDOWS_INTEROP_RE = re.compile(r"(\.exe$|^wsl$)", re.IGNORECASE)

# Escalation tools: a way out of every other rule, never an opt-in.
_ESCALATION_TOOLS = frozenset({"sudo", "doas", "pkexec", "runuser", "su", "sg"})

# Power-state tools: refused outright (operator decision, v1.0.2).
_POWEROFF_TOOLS = frozenset({"reboot", "shutdown", "poweroff", "halt", "telinit"})

# systemctl verbs that change the power state (matched as whole tokens, so
# `systemctl status reboot.service` is not caught).
_SYSTEMCTL_POWEROFF_VERBS = frozenset({
    "poweroff", "reboot", "halt", "suspend", "hibernate", "hybrid-sleep",
    "suspend-then-hibernate", "kexec",
})

# Soft-list user/account tools (argv rules, not regexes: a regex like
# `\bcrontab\s+-r\b` would fire on `cat ~/crontab -r`).
_USER_ADMIN_TOOLS = frozenset({
    "useradd", "userdel", "usermod", "passwd", "groupadd", "groupdel",
})

# ssh options that take a separate value, so their value is not mistaken
# for the remote host or the remote command.
_SSH_VALUE_FLAGS = frozenset({
    "-b", "-c", "-D", "-e", "-F", "-i", "-J", "-L", "-l", "-m", "-O",
    "-o", "-p", "-Q", "-R", "-S", "-W", "-w",
})


def _consume_wrapper_args(name: str, rest: list[str]) -> int:
    """How many of ``rest`` belong to the wrapper ``name`` itself.

    Returns the number of arguments to skip. Scanning stops at the first
    non-flag, non-assignment token: that is where the real command starts —
    except for the wrappers in ``_WRAP_LEADING_POSITIONAL``, whose first
    positional belongs to the wrapper and is skipped once.
    """
    value_flags = _WRAP_VALUE_FLAGS[name]
    index = 0
    consumed_positional = False
    consumed_value_flag = False
    while index < len(rest):
        arg = rest[index]
        if arg == "--":
            return index + 1
        if arg.startswith("--"):
            if "=" in arg:
                index += 1                      # --long=value
            elif arg in value_flags:
                index += 2                      # --long value
                consumed_value_flag = True
            else:
                index += 1                      # value-less long flag
            continue
        if arg.startswith("-") and len(arg) > 1:
            if arg in value_flags:
                index += 2                      # -X value
                consumed_value_flag = True
                continue
            if len(arg) > 2 and arg[:2] in value_flags:
                index += 1                      # attached value (`-o0`)
                continue
            if name == "nice" and len(arg) == 2 and arg[1].isdigit():
                index += 1                      # `nice -5 cmd`
                continue
            index += 1                          # value-less flag / flag group
            continue
        if name == "env" and _ASSIGNMENT_RE.match(arg):
            index += 1                          # env FOO=1 cmd
            continue
        if name in _WRAP_LEADING_POSITIONAL and not consumed_positional:
            # taskset/chrt only take their leading positional (mask /
            # priority) in the no-value-flag form; with `-c LIST` or `-p PID`
            # the command follows immediately.
            if name in ("taskset", "chrt") and consumed_value_flag:
                break
            consumed_positional = True
            index += 1                          # duration / mask / priority / lock
            continue
        break
    return index


def _peel_wrappers(argv: list[str]) -> list[str] | None:
    """Strip known wrappers so the rules see the real command.

    Returns the peeled argv, or ``None`` when the shape cannot be inspected
    (``env -S '...'`` embeds a whole command line in one string).
    """
    peeled = list(argv)
    for _ in range(_MAX_PEEL_DEPTH):
        if not peeled:
            return peeled
        name = _basename(peeled[0])
        if name not in _WRAP_VALUE_FLAGS:
            return peeled
        if name == "exec" and _exec_has_inline_payload(peeled[1:]):
            # `exec -c STRING` runs a command string: it is not a wrapper
            # to peel, it is an inline payload the rules must refuse.
            return peeled
        if name == "env" and any(
            arg.startswith(prefix) for arg in peeled[1:] for prefix in _SPLIT_STRING_PREFIXES
        ):
            return None
        if name == "command" and peeled[1:2] and peeled[1].startswith("-") and peeled[1] != "-p":
            # `command -v x` / `-V x` are queries, not executions.
            return peeled
        consumed = _consume_wrapper_args(name, peeled[1:])
        peeled = peeled[1 + consumed:]
    return peeled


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
            # `||` and `&&` are their own separators: `a || b` is an OR (b's
            # stdin is NOT a's output), so a pipe-into-executor check must
            # not fire across it. The doubled operator is consumed whole.
            if i + 1 < n and command[i + 1] == ch and ch in "|&":
                end_segment(ch + ch)
                i += 2
            else:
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


def _all_targets(args: list[str]) -> list[str]:
    """Every non-flag argument.

    A destructive command can carry several targets (`chmod --recursive 777
    MODE /` puts the mode first; `rm -fr 777 /` deletes BOTH), so the rules
    must check them all, not just the first one.
    """
    after_separator = False
    out: list[str] = []
    for arg in args:
        if arg == "--":
            after_separator = True
            continue
        if not after_separator and arg.startswith("-") and arg != "-":
            continue
        out.append(arg)
    return out


def _resolve_target(token: str, home: str, cwd: str | None) -> str | None:
    """Resolve a path argument, or return ``None`` if it cannot be verified.

    ``None`` means "the real target is decided at run time" — a variable, a
    command substitution, a backtick. Those cannot be checked, so the caller
    has to refuse them.

    A RELATIVE target with no known cwd also returns ``None``: guessing a
    base directory would let a runtime `cd` decide where the deletion lands.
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
        if cwd is None:
            return None
        text = os.path.join(cwd, text)
    return os.path.normpath(text)


def _last_target(args: list[str]) -> str | None:
    """The LAST non-flag argument: for cp/mv/install/ln, the destination."""
    last: str | None = None
    for arg in args:
        if not arg.startswith("-") or arg == "-":
            last = arg
    return last


def _is_destructive_path(path: str, home: str) -> bool:
    """True when deleting/chmod-ing ``path`` would damage the system.

    ``/tmp`` and ``/var/tmp`` are fully exempt (scratch space). ``/home``
    and ``/Users`` exempt their CHILDREN — deleting something inside them is
    the user's own business — but the exact root itself is destructive:
    wiping every home directory at once is as bad as wiping ``/``. The
    exemption is matched on whole path components, so ``/homex`` is not
    ``/home``.
    """
    normalised = os.path.normpath(path)
    if normalised == "/":
        return True
    if normalised == os.path.normpath(home):
        return True
    for exempt in _EXEMPT_ROOTS:
        if normalised == exempt:
            return exempt in _EXEMPT_ROOT_DESTRUCTIVE_SELF
        if normalised.startswith(exempt + "/"):
            return False
    return normalised.startswith("/")


def _xargs_remainder(args: list[str]) -> list[str]:
    """The command xargs is going to run, as an argv (from its name onward)."""
    skip_next = False
    for index, arg in enumerate(args):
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
        return args[index:]
    return []


def _smuggled_reason(name: str, argv: list[str]) -> str | None:
    """Why a command smuggled behind `xargs` / `find -exec` is refused.

    The command those tools run must clear the same rules as a direct
    one: `xargs cmd.exe` reaches Windows, `xargs sudo` escalates, and
    `xargs exec -c '...'` runs a command string.
    """
    reason = _escalation_reason(name) or _interop_reason(name)
    if reason:
        return reason
    if name == "exec" and _exec_has_inline_payload(argv[1:]):
        return "exec -c: the real command cannot be inspected"
    return None


def _rule_xargs(argv: list[str], home: str, cwd: str | None) -> str | None:
    """`xargs rm` is `rm` with the arguments coming from somewhere else.

    Wrappers in front of the command are peeled first, so `xargs env rm`
    is caught too.
    """
    if _basename(argv[0]) != "xargs":
        return None
    remainder = _peel_wrappers(_xargs_remainder(argv[1:]))
    if remainder is None:
        return "xargs: the real command cannot be inspected"
    if not remainder:
        return None
    name = _basename(remainder[0])
    if name == "rm":
        return "xargs rm: recursive delete"
    return _smuggled_reason(name, remainder)


# --- the rules --------------------------------------------------------

def _escalation_reason(name: str) -> str | None:
    """Why a command NAME is refused as an escalation tool.

    Split out of the rule so it can be applied to the command that
    `xargs` or `find -exec` is going to run, not only to the leader.
    """
    if name in _ESCALATION_TOOLS:
        return (
            f"{name}: privilege escalation is not available "
            "through this server"
        )
    return None


def _interop_reason(name: str) -> str | None:
    """Why a command NAME is refused as Windows interop.

    Split out of the rule so it can be applied to the command that
    `xargs` or `find -exec` is going to run, not only to the leader.
    """
    if _WINDOWS_INTEROP_RE.search(name):
        return (
            f"{name}: Windows interop runs outside this denylist "
            "(use the WSL equivalents instead)"
        )
    return None


def _rule_escalation(argv: list[str], home: str, cwd: str | None) -> str | None:
    """Privilege escalation is the way out of every other rule, never an
    opt-in: `sudo`, `doas`, `pkexec`, `runuser`, `su` and `sg`."""
    return _escalation_reason(_basename(argv[0]))


def _rule_windows_interop(argv: list[str], home: str, cwd: str | None) -> str | None:
    """Windows binaries are a second, uninspectable command surface.

    WSL interop executes `.exe` files (and `wsl`) as the WINDOWS user, with
    a whole second operating system's worth of commands outside every rule
    this module has. Refused outright (operator decision, v1.0.2).
    """
    return _interop_reason(_basename(argv[0]))


def _exec_has_inline_payload(rest: list[str]) -> bool:
    """True when `exec` carries an inline command string (`exec -c '...'`).

    Only the flags BEFORE the command word belong to exec: `exec -a NAME
    cmd` renames the process and still runs `cmd`, so `-a` must not be
    mistaken for an inline payload.
    """
    for arg in rest:
        if not arg.startswith("-"):
            return False
        if arg == "--command" or (len(arg) > 1 and "c" in arg[1:]):
            return True
    return False


def _rule_inline_shell(argv: list[str], home: str, cwd: str | None) -> str | None:
    """A shell payload behind an interpreter cannot be inspected.

    ``bash script.sh`` stays allowed: the script is a file on disk. Only the
    inline form (``bash -c '...'``) hides the real command. ``watch`` and
    ``env -S`` run their payload through a shell too, so they are refused
    the same way.
    """
    command = _basename(argv[0])
    if command in ("eval", "source", ".", "watch"):
        return f"{command}: the real command cannot be inspected"
    if command in _SHELL_INTERPRETERS and _has_flag(argv[1:], "c", "--command"):
        return f"{command} -c: the real command cannot be inspected"
    if command == "exec" and _exec_has_inline_payload(argv[1:]):
        # `exec -c STRING` runs a command string, exactly like `sh -c`.
        return "exec -c: the real command cannot be inspected"
    return None


def _rule_ssh(argv: list[str], home: str, cwd: str | None) -> str | None:
    """A remote command runs on another host, where this denylist has no say.

    ``ssh host`` (interactive login) stays allowed. Anything that carries a
    remote command line — ``ssh host 'rm -fr /'`` — is refused, the same
    rationale as ``bash -c``. Known value-flags are skipped so their value
    is not mistaken for the command (``ssh -L 8080:host host``).
    """
    if _basename(argv[0]) != "ssh":
        return None
    positionals = 0
    skip_next = False
    for arg in argv[1:]:
        if skip_next:
            skip_next = False
            continue
        if arg.startswith("-") and len(arg) > 1:
            if arg in _SSH_VALUE_FLAGS:
                skip_next = True
            continue
        positionals += 1
    if positionals >= 2:
        return "ssh: the remote command cannot be inspected"
    return None


def _rule_block_device_write(argv: list[str], home: str, cwd: str | None) -> str | None:
    """`cp`/`mv`/`install`/`ln` onto a raw block device destroys it.

    Only the DESTINATION is checked (the last non-flag argument), so backing
    a device UP (`cp /dev/sda /tmp/disk.img`) stays allowed. The value of
    `-t`/`--target-directory` is a destination too.
    """
    name = _basename(argv[0])
    if name not in ("cp", "mv", "install", "ln"):
        return None
    args = argv[1:]
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            resolved = _resolve_target(arg, home, cwd)
            if resolved is not None and _BLOCK_DEVICE.match(resolved):
                return f"{name}: -t targets the raw device {arg}"
            continue
        if arg in ("-t", "--target-directory"):
            skip_next = True
            continue
        if arg.startswith("--target-directory="):
            value = arg.split("=", 1)[1]
            resolved = _resolve_target(value, home, cwd)
            if resolved is not None and _BLOCK_DEVICE.match(resolved):
                return f"{name}: --target-directory targets the raw device {value}"
    dest = _last_target(args)
    if dest is None:
        return None
    resolved = _resolve_target(dest, home, cwd)
    if resolved is not None and _BLOCK_DEVICE.match(resolved):
        return f"{name}: writing over the raw device {dest}"
    return None


def _rule_poweroff(argv: list[str], home: str, cwd: str | None) -> str | None:
    """Power-state changes take the whole machine down (v1.0.2)."""
    name = _basename(argv[0])
    if name in _POWEROFF_TOOLS:
        return f"{name}: powers off or restarts the machine"
    if name == "init":
        # `init 0` / `init 6` change the runlevel; a project script called
        # `init` (or `./init`) without such an argument stays allowed.
        first = _first_target(argv[1:])
        if first in ("0", "6"):
            return "init: powers off or restarts the machine"
    if name == "systemctl":
        for arg in argv[1:]:
            if arg in _SYSTEMCTL_POWEROFF_VERBS:
                return f"systemctl {arg}: powers off or restarts the machine"
    return None


def _rule_crontab(argv: list[str], home: str, cwd: str | None):
    """`crontab -r` wipes the user's whole crontab without root (SOFT)."""
    if _basename(argv[0]) != "crontab":
        return None
    if "-r" in argv[1:] or "--remove" in argv[1:]:
        return ("crontab -r removes the user's entire crontab", Class.DANGEROUS)
    return None


def _rule_user_admin(argv: list[str], home: str, cwd: str | None):
    """User/account administration is an explicit opt-in (SOFT)."""
    name = _basename(argv[0])
    if name in _USER_ADMIN_TOOLS:
        return (f"{name}: modifies user or group accounts", Class.DANGEROUS)
    return None


def _rule_rm(argv: list[str], home: str, cwd: str | None) -> str | None:
    """A recursive delete must not be able to reach the system.

    EVERY positional target is checked: `rm -fr 777 /` deletes both, so a
    benign first target must not mask a destructive later one. A target
    that expands at run time cannot be checked and is refused.
    """
    if _basename(argv[0]) != "rm":
        return None
    args = argv[1:]
    if not _has_flag(args, "r", "--recursive") and not _has_flag(args, "R"):
        return None
    targets = _all_targets(args)
    if not targets:
        return None
    for target in targets:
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
            if not following:
                continue
            # The command find runs must clear the same rules as a direct
            # one: `find -exec cmd.exe` reaches Windows, `-exec sudo`
            # escalates.
            peeled = _peel_wrappers([following] + args[index + 2:])
            if peeled is None:
                return f"find {arg}: the real command cannot be inspected"
            if not peeled:
                continue
            name = _basename(peeled[0])
            if name == "rm":
                return f"find {arg} rm: recursive delete"
            reason = _smuggled_reason(name, peeled)
            if reason:
                return f"find {arg}: {reason}"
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
    """A recursive chmod must not be able to reach the system.

    The MODE argument is a positional too (`chmod --recursive 777 /`), so
    every target is checked — a benign first target must not mask a
    destructive later one.
    """
    if _basename(argv[0]) != "chmod":
        return None
    args = argv[1:]
    if not _has_flag(args, "R", "--recursive"):
        return None
    targets = _all_targets(args)
    if not targets:
        return None
    for target in targets:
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


# The argv rules, in the order they are evaluated. A rule returns either a
# plain string (a REJECT — hard floor) or a ``(text, Class)`` tuple, which
# lets a rule land in the SOFT class (`dangerous=true` still executes it).
#
# The ORDER IS PART OF THE PUBLIC API: the index of a rule (``_ARGV_INDEX_BASE
# + its position here``) travels to the client inside ``classification``,
# and the 1.x line promises that the shape of that response does not
# change. The ten rules that shipped in v1.0.1 therefore keep the index
# they had there (1000-1009), and every rule added later goes at the END,
# so a new rule can never move the index of an existing one.
_ARGV_RULES = (
    # --- the rules that shipped in v1.0.1: these indices are FROZEN ---
    _rule_escalation,        # 1000
    _rule_inline_shell,      # 1001
    _rule_rm,                # 1002
    _rule_find,              # 1003
    _rule_xargs,             # 1004
    _rule_device_format,     # 1005
    _rule_dd,                # 1006
    _rule_tee,               # 1007
    _rule_chmod,             # 1008
    _rule_awk_system,        # 1009
    # --- the rules new in v1.0.2: they go at the END, so the indices
    # --- above never move (a client maps 1001 to "inline shell") ---
    _rule_windows_interop,
    _rule_block_device_write,
    _rule_poweroff,
    _rule_ssh,
    _rule_crontab,
    _rule_user_admin,
)

# Index of the pipe-into-executor verdict (kept after the last rule so the
# numbering of the rules themselves never shifts).
_PIPE_RULE_OFFSET = len(_ARGV_RULES)


def _argv_verdict(
    command: str, home: str, cwd: str | None
) -> tuple[str | None, int | None, Class]:
    """Apply the argv rules. Returns ``(rule_text, index, class)`` of the
    first hit, or ``(None, None, Class.SAFE)``.

    Before the rules run, each segment's argv is stripped of known command
    wrappers (`env rm -fr /` is inspected as `rm -fr /`). A top-level `cd`
    is modelled, so a RELATIVE target in a later segment is resolved against
    the directory the command will really run in, not the spawn cwd.
    """
    segments = _split_segments(command)
    # The effective cwd starts at the spawn cwd and follows top-level `cd`s.
    # `None` means "no longer verifiable" (a cd that expands at run time).
    cwd_eff = cwd
    for position, (argv, separator) in enumerate(segments):
        if not argv:
            continue

        # --- cd modelling (on the raw argv, before peeling) ---
        # Only sequence separators propagate the cwd: after `|` or `&` the
        # cd ran in a subshell, and after `||` the cd may not have run at all.
        if (
            _basename(argv[0]) == "cd"
            and separator not in ("|", "||", "&")
            and len(argv) > 1
        ):
            resolved = _resolve_target(argv[1], home, cwd_eff)
            cwd_eff = resolved  # None -> unverifiable from here on

        # --- escalation first, on the raw leader ---
        hit = _rule_escalation(argv, home, cwd_eff)
        if hit is not None:
            return hit, _ARGV_INDEX_BASE + 0, Class.REJECT

        # --- peel the wrappers, then apply the rules to the real command ---
        peeled = _peel_wrappers(argv)
        if peeled is None:
            return (
                "env -S: the whole command line is embedded in one string, "
                "so it cannot be inspected",
                _ARGV_INDEX_BASE + 0,
                Class.REJECT,
            )
        if peeled:
            for offset, rule in enumerate(_ARGV_RULES):
                hit = rule(peeled, home, cwd_eff)
                if hit is None:
                    continue
                if isinstance(hit, tuple):
                    text, cls = hit
                    return text, _ARGV_INDEX_BASE + offset, cls
                return hit, _ARGV_INDEX_BASE + offset, Class.REJECT

        # --- a redirect into a block device destroys it ---
        if separator == ">" and position + 1 < len(segments):
            next_argv = segments[position + 1][0]
            if next_argv and _BLOCK_DEVICE.match(os.path.normpath(next_argv[0])):
                return (
                    f"redirection into {next_argv[0]}: writing to the raw device",
                    _ARGV_INDEX_BASE + _PIPE_RULE_OFFSET,
                    Class.REJECT,
                )

        # --- a pipe into an executor runs whatever came down the pipe ---
        if separator == "|" and position + 1 < len(segments):
            next_argv = _peel_wrappers(segments[position + 1][0]) or []
            if next_argv and _basename(next_argv[0]) in _PIPE_EXECUTORS:
                return (
                    f"pipe into {_basename(next_argv[0])}: the piped content is executed",
                    _ARGV_INDEX_BASE + _PIPE_RULE_OFFSET + 1,
                    Class.REJECT,
                )
    return None, None, Class.SAFE


# --- command substitution ---------------------------------------------

_MAX_SUBST_DEPTH = 4


def _scan_paren(text: str, start: int, bodies: list[str]) -> int:
    """Collect a balanced ``$( ... )`` body starting after the opening paren.

    Quote-aware, so a ``)`` inside quotes does not close the group (bash
    semantics). Nested ``$(...)`` and backticks are collected recursively.
    An unclosed group swallows the rest of the text — over-capturing is the
    safe direction for a denylist. Returns the index just past the group.
    """
    depth = 1
    quote: str | None = None
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if quote == '"':
            if ch == '"':
                quote = None
                i += 1
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "(":
                i = _scan_paren(text, i + 2, bodies)
                continue
            if ch == "`":
                close = text.find("`", i + 1)
                bodies.append(text[i + 1:close] if close != -1 else text[i + 1:])
                i = close + 1 if close != -1 else n
                continue
            i += 1
            continue
        if ch == "'":
            quote = "'"
            i += 1
            continue
        if ch == '"':
            quote = '"'
            i += 1
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "(":
            i = _scan_paren(text, i + 2, bodies)
            continue
        if ch == "`":
            close = i + 1
            while close < n and text[close] != "`":
                if text[close] == "\\":
                    close += 1
                close += 1
            bodies.append(text[i + 1:close] if close < n else text[i + 1:])
            i = close + 1 if close < n else n
            continue
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth -= 1
            if depth == 0:
                bodies.append(text[start:i])
                return i + 1
            i += 1
            continue
        i += 1
    bodies.append(text[start:])  # unclosed — over-capture
    return n


def _extract_substitutions(command: str) -> list[str]:
    """The bodies of ``$(...)`` and backticks, honouring quoting.

    Inside single quotes nothing substitutes, so those spans are skipped.
    Inside DOUBLE quotes ``$(...)`` and backticks still substitute, so they
    are collected there too.
    """
    bodies: list[str] = []
    quote: str | None = None
    i = 0
    n = len(command)
    while i < n:
        ch = command[i]
        if quote == "'":
            if ch == "'":
                quote = None
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if quote == '"':
            if ch == '"':
                quote = None
                i += 1
                continue
            if ch == "$" and i + 1 < n and command[i + 1] == "(":
                i = _scan_paren(command, i + 2, bodies)
                continue
            if ch == "`":
                close = command.find("`", i + 1)
                bodies.append(command[i + 1:close] if close != -1 else command[i + 1:])
                i = close + 1 if close != -1 else n
                continue
            i += 1
            continue
        if ch == "'":
            quote = "'"
            i += 1
            continue
        if ch == '"':
            quote = '"'
            i += 1
            continue
        if ch == "$" and i + 1 < n and command[i + 1] == "(":
            i = _scan_paren(command, i + 2, bodies)
            continue
        if ch == "`":
            close = i + 1
            while close < n and command[close] != "`":
                if command[close] == "\\":
                    close += 1
                close += 1
            bodies.append(command[i + 1:close] if close < n else command[i + 1:])
            i = close + 1 if close < n else n
            continue
        i += 1
    return bodies


# --- the entry point --------------------------------------------------

def _match(patterns: list[str], command: str) -> tuple[str | None, int | None]:
    for idx, pat in enumerate(patterns):
        if re.search(pat, command):
            return pat, idx
    return None, None


def _verdict(command: str, home: str, cwd: str, depth: int) -> Classification:
    """The two nets plus substitution recursion, with the strictest verdict."""
    pat, idx = _match(REJECT_PATTERNS, command)
    if pat is not None:
        return Classification(Class.REJECT, pat, idx)

    rule, rule_index, cls = _argv_verdict(command, home, cwd)
    if rule is not None:
        return Classification(cls, rule, rule_index)

    if depth < _MAX_SUBST_DEPTH:
        for body in _extract_substitutions(command):
            inner = _verdict(body, home, cwd, depth + 1)
            if inner.cls is not Class.SAFE:
                return inner

    pat, idx = _match(DANGEROUS_PATTERNS, command)
    if pat is not None:
        return Classification(Class.DANGEROUS, pat, idx)

    return Classification(Class.SAFE, None, None)


def classify(command: str, cwd: str | None = None) -> Classification:
    """Classify a command string.

    REJECT is checked first (hard floor), then DANGEROUS. Anything else is
    SAFE. The argv rules run with the strictest verdict, so a rule that only
    the tokeniser can see still wins over a regex match. Command
    substitutions (``$(...)``, backticks — also inside double quotes) are
    classified recursively and their verdict counts, so
    ``echo $(rm -fr /)`` is refused like the bare command. Known command
    wrappers are peeled first, so ``env rm -fr /`` and
    ``timeout 60 rm -fr /`` are refused too.

    Args:
        command: The command line.
        cwd: The directory the command would run in. Used to resolve
            relative paths (``rm -rf ../..``) and to model top-level
            ``cd``s. Optional: when it is not given, relative paths are
            resolved against $HOME, which is where the executor would run
            them.
    """
    home = os.path.expanduser("~")
    if cwd is None:
        cwd = home
    return _verdict(command, home, cwd, depth=0)

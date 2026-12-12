"""Shell rule pack: commands that matter when a privileged user runs the
script (cron, sudo, SUID wrappers): code evaluation, sourcing, downloads,
archive/ownership tools that expand wildcards, credentials on the command line."""

from __future__ import annotations

from typing import Optional

from .base import ApiRule, CallView, LanguageRules
from .common import COMMON_KV

R = ApiRule


def _shell_c(cv: CallView) -> Optional[dict]:
    if any(a in ("-c", "-ic", "-lc") for a in cv.args if a is not None):
        return {"note": "runs its -c argument as a new shell command line"}
    return {"skip": True}


def _find(cv: CallView) -> Optional[dict]:
    if any(a in ("-exec", "-execdir", "-ok", "-okdir") for a in cv.args if a is not None):
        return {"note": "-exec runs a command for every match"}
    return {"sink": None}


def _chmod(cv: CallView) -> Optional[dict]:
    lits = [a for a in cv.args if a is not None]
    for a in lits:
        if "s" in a and ("+" in a or "=" in a) and a[0] in "ugoa+=" or (a.isdigit() and len(a) == 4 and a[0] in "4267"):
            return {"flag": "high", "flag_title": "SUID/SGID bit set by script",
                    "note": "a SUID/SGID file runs with its owner's privileges; on a writable or abusable binary this is a "
                            "privilege escalation"}
        if a in ("777", "0777", "666", "0666", "o+w", "a+w", "go+w"):
            return {"flag": "medium", "flag_title": "World-writable permissions set by script",
                    "note": "anyone can modify the target; if root later runs or sources it, that is code execution as root"}
    return None


def _sudo(cv: CallView) -> Optional[dict]:
    return {"note": "runs the rest of the line as another user (check sudo -l for NOPASSWD/env_keep)"}


def _password_cli(cv: CallView) -> Optional[dict]:
    lits = [a for a in cv.args if a is not None]
    for i, a in enumerate(lits):
        if (a.startswith("-p") and len(a) > 2 and cv.name in ("mysql", "mysqldump", "mysqladmin")) or \
                a.startswith(("--password=", "--pass=")) or \
                (a == "-p" and cv.name == "sshpass" and i + 1 < len(lits)):
            return {"flag": "high", "flag_title": "Password passed on the command line",
                    "note": "visible to every local user in ps / /proc/<pid>/cmdline while it runs, and in shell history; "
                            "also a credential to reuse elsewhere"}
    return None


API = [
    R("sh.eval", ("eval",), "code-eval", "evaluates its arguments as a shell command line", sink="code", severity="critical"),
    R("sh.shell-c", ("bash", "sh", "dash", "zsh", "ksh", "busybox"), "exec", "starts a shell", sink="command",
      severity="critical", check=_shell_c),
    R("sh.source", ("source", "_"), "code-eval", "runs another file as shell code in this shell (source / .)",
      sink="path", sink_args=(0,), severity="critical",
      note="whoever can write the sourced file runs code as the script's user"),
    R("sh.exec", ("exec",), "exec", "replaces the shell with another program", sink="command", severity="high"),
    R("sh.xargs", ("xargs", "parallel"), "exec", "runs a command for each input item", sink="command", severity="high"),
    R("sh.find", ("find",), "fs", "searches the filesystem", sink="command", severity="high", check=_find),
    R("sh.su", ("sudo", "su", "doas", "pkexec", "runuser"), "privilege", "runs a command as another user", check=_sudo),
    R("sh.fs-write", ("rm", "cp", "mv", "ln", "tee", "dd", "install", "truncate", "shred", "mkdir", "touch", "unlink"),
      "fs-write", "creates, copies, moves or deletes files", sink="path", severity="high", confidence=0.7),
    R("sh.chmod", ("chmod", "chown", "chgrp", "setfacl", "setcap"), "privilege", "changes file ownership/permissions",
      sink="path", severity="high", confidence=0.7, check=_chmod),
    R("sh.fs-read", ("cat", "head", "tail", "less", "more", "grep", "awk", "sed", "base64", "xxd", "strings", "nl", "tac"),
      "fs-read", "reads files", sink="path", severity="medium", confidence=0.6),
    R("sh.archive", ("tar", "zip", "unzip", "7z", "7za", "gzip", "gunzip", "rsync", "cpio", "bzip2", "xz"), "compression",
      "creates or extracts archives / syncs files", sink="path", severity="high", confidence=0.7),
    R("sh.download", ("curl", "wget", "fetch", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "tftp", "scp", "ssh"),
      "network", "talks to the network / downloads", sink="ssrf", severity="medium", confidence=0.7),
    R("sh.sql", ("mysql", "psql", "sqlite3", "mongo", "mongosh", "sqlcmd", "mysqldump"), "sql", "runs a database client",
      sink="sql", severity="high", confidence=0.7, check=_password_cli),
    R("sh.sshpass", ("sshpass", "smbclient", "rpcclient", "xfreerdp", "ldapsearch"), "auth",
      "authenticates to a remote service", check=_password_cli),
    R("sh.crontab", ("crontab", "at", "systemctl", "service", "update-rc_d"), "persistence", "schedules or manages services"),
    R("sh.read", ("read", "mapfile", "readarray"), "input", "reads a line from standard input (the user)", source="stdin"),
    R("sh.env", ("env", "printenv", "export", "set"), "env", "works with environment variables"),
    R("sh.python", ("python", "python2", "python3", "perl", "ruby", "php", "node", "lua"), "exec",
      "runs an interpreter", sink="command", severity="high", confidence=0.7,
      check=lambda cv: None if any(a in ("-c", "-e", "-r") for a in cv.args if a is not None) else {"sink": None}),
    R("sh.encoding", ("base64", "xxd", "openssl", "gpg"), "encoding", "encodes / decodes / encrypts data"),
]

RULES = LanguageRules(
    language="bash",
    api=API,
    kv=list(COMMON_KV),
)

#!/usr/bin/env python3
"""verify_all_tags.py — verify every local tag matches its remote target.

Release tooling referenced by docs/DEV_PLAN_V0150.md. Compares each local
tag against the remote tag with the SAME annotated-tag peeling git does
(``^{}`` target for annotated tags, object name for lightweight tags), so
a re-pointed or half-pushed tag cannot pass unnoticed.

Usage:
    MIZAN_GH_TOKEN=... python scripts/verify_all_tags.py [REMOTE]

- REMOTE defaults to ``origin``.
- The token is read from MIZAN_GH_TOKEN (or `gh auth token` as fallback)
  and is injected through a ONE-SHOT inline credential helper passed via
  ``git -c``: it lives only in the environment of that single process.
  Review 3ad1cd4 #4: the previous design rewrote the remote URL with
  ``git remote set-url`` — the token persisted in ``.git/config`` between
  the write and the cleanup, and any interruption before the restore
  leaked it. The remote URL is now NEVER modified; nothing is restored
  because nothing is mutated. Masking rules cover BOTH the command repr
  and stderr (the old ``sh`` masked stderr only and leaked the command
  list, which had carried the authed URL). Full ``%(refname)`` masking
  rules from the 2026-11-15 lesson are unchanged.

Exit codes: 0 = all tags match, 1 = mismatch/missing found,
2 = could not collect remote refs (or no token available).
"""
import subprocess
import sys
import os
import re

TOKEN_RE = re.compile(r"(ghp_[A-Za-z0-9]+|github_pat_[A-Za-z0-9_]+|gho_[A-Za-z0-9]+)")


def mask(text):
    return TOKEN_RE.sub("<TOKEN>", str(text))


def sh(cmd, env=None):
    result = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if result.returncode != 0:
        # Mask the WHOLE message: the command repr and the stderr are
        # both leak surfaces (review 3ad1cd4 #4).
        raise RuntimeError(mask(f"{cmd} failed: {result.stderr}"))
    return result.stdout


def credential_env(token):
    """Environment for one authenticated git invocation.

    The token travels ONLY via the process environment; the inline
    credential helper reads it from there at ask-time. It is never
    written to disk, never placed in argv, never placed in config.
    """
    env = dict(os.environ)
    env["MIZAN_GH_TOKEN"] = token
    env["GIT_TERMINAL_PROMPT"] = "0"    # never hang on an interactive prompt
    return env


def local_tags():
    tags = {}
    for line in sh(["git", "for-each-ref", "--format=%(refname) %(objectname) %(*objectname)",
                    "refs/tags"]).splitlines():
        parts = line.split()
        refname = parts[0]          # full refname — never refname:short
        name = refname[len("refs/tags/"):]
        obj, peeled = parts[1], (parts[2] if len(parts) > 2 else "")
        tags[name] = peeled if peeled else obj
    return tags


def remote_tags(remote, token=None):
    if token:
        helper = ("!f() { printf 'username=x-access-token\\npassword=%s\\n' "
                  "\"$MIZAN_GH_TOKEN\"; }; f")
        out = sh(["git", "-c", f"credential.helper={helper}",
                  "ls-remote", "--tags", remote],
                 env=credential_env(token))
    else:
        out = sh(["git", "ls-remote", "--tags", remote])
    refs = {}
    for line in out.splitlines():
        obj, ref = line.split(maxsplit=1)
        ref = ref.strip()
        if ref.endswith("^{}"):
            refs[ref[:-3]] = obj    # peeled target wins for annotated tags
        elif ref not in refs:
            refs[ref] = obj
    return {r[len("refs/tags/"):]: o for r, o in refs.items()}


def main():
    remote = sys.argv[1] if len(sys.argv) > 1 else "origin"
    local = local_tags()
    token = os.environ.get("MIZAN_GH_TOKEN", "").strip()
    if not token:
        try:
            token = sh(["gh", "auth", "token"]).strip()
        except (RuntimeError, OSError):
            token = ""
    if not token:
        print("ERROR: no token (set MIZAN_GH_TOKEN or run `gh auth login`)")
        return 2
    try:
        remote_refs = remote_tags(remote, token=token)
    except (RuntimeError, OSError) as exc:
        # The exception text is masked at construction; mask once more
        # at the boundary so no path can print an unmasked secret.
        print("ERROR:", mask(str(exc)))
        return 2

    ok = missing = mismatched = 0
    for name, target in sorted(local.items()):
        if name not in remote_refs:
            print(f"MISSING  {name} (not on remote)")
            missing += 1
        elif remote_refs[name] != target:
            print(f"MISMATCH {name} local={target[:12]} remote={remote_refs[name][:12]}")
            mismatched += 1
        else:
            print(f"OK       {name} -> {target[:12]}")
            ok += 1

    head = sh(["git", "rev-parse", "HEAD"]).strip()[:12]
    print(f"\nsummary: {ok} OK, {mismatched} mismatched, {missing} missing; HEAD={head}")
    return 0 if (missing == 0 and mismatched == 0) else 1


if __name__ == "__main__":
    sys.exit(main())

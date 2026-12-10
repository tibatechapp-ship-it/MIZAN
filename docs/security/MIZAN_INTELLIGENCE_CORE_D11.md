# MIZAN Intelligence Core — D11 Scheduled Snapshot Runner

## Scope

D11 operationalizes D8 snapshots with a daily, read-only GitHub Actions workflow and a manual dispatch option.

The collector:
- traverses repository directories without following symlink directories;
- opens source files beneath a root directory descriptor with no-follow flags;
- accepts only regular UTF-8 Python files;
- enforces maximum file count, per-file bytes, and total bytes;
- records every skipped or unsupported source condition;
- never imports or executes scanned project code.

The workflow has `contents: read`, disables persisted checkout credentials, and uploads a 30-day JSON artifact. It does not write commits, open PRs, or change repository refs.

## Limits

This runner is a Python-only source inventory. It is not a runtime monitor and does not include non-Python language analysis. The directory-descriptor protections depend on platform support for `O_DIRECTORY`, `O_NOFOLLOW`, and `dir_fd`; unsupported platforms fail closed. The scheduled workflow is only active after this workflow is reviewed and merged by a human.

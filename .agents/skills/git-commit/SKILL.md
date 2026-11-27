---
name: git-commit
description: Standardize git staging, commit messages, and push checks for Personal VPN Manager.
---

# git-commit

Follow this workflow whenever staging, committing, or pushing changes in this repository:

## 1. Pre-commit Hygiene & Secret Check
1. Run `git status -sb` and `git diff --stat` to inspect all modified and untracked files.
2. Stage **only** approved files for the current task; leave unrelated worktree edits untouched.
3. Inspect `git diff --staged` before committing and verify that **no sensitive assets** are included:
   - SSH private keys, Reality private keys, WireGuard private keys, client UUIDs, Hysteria2/SSH passwords, raw subscription tokens, `.pvm-workspace`, `*.sqlite3`, `.age` backups, or scratch logs.
4. Keep sub-repositories committed before parent submodule pointer updates if any submodules exist.

## 2. Commit Message Format
Use Conventional Commits:

```text
<type>(<scope>): <concise summary of the goal>

- <concrete change 1>
- <concrete change 2>
- <verification run and scope>
```

- **Types**: `feat`, `fix`, `refactor`, `test`, `docs`, `chore`.
- **Scopes**: `desktop`, `sub`, `nodes`, `ssh`, `probe`, `skills`, `docs`, etc.
- **Language**: Either English or Simplified Chinese is acceptable — prioritize clarity, precision, and searchability for future development.
- Always include a blank line between the subject line and the bullet points.

## 3. Safety & Push Rules
- Respect existing git hooks; if a hook rejects a commit, stop and report instead of bypassing (`--no-verify` is forbidden).
- Never force-push or amend commits already pushed to a remote.
- Only run `git push` when the user asks or approves pushing.
- After pushing, verify with `git status -sb` and `git log -n 3 --oneline`.

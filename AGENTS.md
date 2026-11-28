# Multi-Agent Coordination & Safe Editing Rules

This repository is worked on by multiple autonomous agents (AntiGravity and OpenCode). Every agent MUST follow these rules to prevent overwriting each other's changes or losing work:

1. **Never Overwrite Another Agent's Changes**:
   - Before editing any file, run `git status --porcelain` and `git diff <file>`.
   - Always read the current file on disk in full immediately before editing so any fixes made by another agent are preserved and merged cleanly—never replace a file blindly from stale memory.
   - Never run destructive git commands (`git reset --hard`, `git checkout -- <file>`, `git clean -fd`) unless explicitly instructed by the user.

2. **Save & Checkpoint Work Continuously**:
   - After completing any verified fix, test suite, or phase, run `git status --porcelain`, verify `.gitignore` excludes build outputs and binaries, check that no secrets are staged, and create a local checkpoint commit (plus a backup branch/tag if starting a major phase) so progress is never lost on server restarts.
   - When AntiGravity and OpenCode must work concurrently on the same repository, isolate their edits to separate git branches/worktrees (`git worktree add`) or strictly non-overlapping file sets, and merge carefully via Git.

3. **Device Memory & Gradle Safety**:
   - Never run two Gradle builds simultaneously on this 3.5 GB RAM phone (`ps` check first).
   - Keep existing files intact (zero deletion unless explicitly ordered).

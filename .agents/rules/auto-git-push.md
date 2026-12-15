# Automatic GitHub Commit & Push Rule

For every task in this repository (`ThreatFusion_mini_project`) where Antigravity creates, modifies, or deletes project files:

1. **Before finishing your turn**:
   - Run `git status --short` to inspect all changed and untracked files.
   - **Secret & credential guard**: NEVER stage or commit `.env`, `.env.*` (other than `.env.example` with empty secret values), API keys, tokens, passwords, or credentials. Verify `.gitignore` excludes them before staging.
   - Stage the relevant project changes (`git add <paths>` or `git add -A` after verifying no secrets/unwanted artifacts are included).
   - Commit with a clear, descriptive commit message summarizing the implemented changes.
   - Push to the existing branch on `origin`: `git push origin main` (do NOT create a new branch unnecessarily).
2. **Safety prohibitions**:
   - NEVER use `git push --force` or `git push -f`.
   - If authentication fails, report the exact error and explain how to fix Git credentials/token authentication.
   - If `git push` is rejected due to remote conflicts (non-fast-forward), stop and explain the conflict to the user instead of force-pushing.
3. **Verification**:
   - Confirm `git push origin main` exited with code `0` and report the commit hash in the final response.

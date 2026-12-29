# Persistent Workspace Rule: Automatic GitHub Synchronization

Whenever Antigravity completes any coding task that creates, modifies, or deletes files in this repository (`ThreatFusion_mini_project`), execute this workflow automatically **without waiting for the user to ask**:

1. **Inspect Changes (`git status`)**:
   - Run `git status --short` to detect all modified and newly created files.
   - **Never** overwrite, discard, `git checkout --`, or `git reset --hard` local user changes.

2. **Secret & Artifact Guard**:
   - **NEVER** stage or commit `.env`, `.env.*` (except `.env.example` with empty secret values), API keys, passwords, credentials, temporary debugging files (`_tmp*`, `_test_out*`, `*.log`), or generated/runtime database files (`*.db`, `*.db-wal`, `*.db-shm`) unless explicitly requested by the user.

3. **Run Relevant Tests**:
   - Run the relevant automated test suite(s) and/or build checks for the modified modules before committing.
   - If any test fails, **STOP** — do not commit or push; report the failure to the user.

4. **Stage & Commit**:
   - Stage only the intended project files (`git add <paths>`).
   - Create a clear, meaningful commit message describing the actual changes made.
   - Commit the staged changes (`git commit -m "..."`).

5. **Safe Rebase & Push to `origin/main`**:
   - Run `git fetch origin main`.
   - If `origin/main` has new commits from other contributors, safely integrate them using `git pull --rebase origin main`.
   - If rebase/merge conflicts occur, **STOP** immediately (do not force-resolve or discard user work) and report the conflicting files to the user.
   - Push to `origin/main` (`git push origin main`).
   - **NEVER** use `git push --force` or `git push -f`.
   - If authentication fails or the push is rejected, **STOP** and report the exact error and remediation steps.

6. **Report**:
   - Include the commit hash and push verification (`origin/main`) in the final response.

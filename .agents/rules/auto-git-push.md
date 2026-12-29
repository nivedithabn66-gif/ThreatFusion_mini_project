# Persistent Workspace Rule: Automatic GitHub Synchronization

**Repository:** `https://github.com/nivedithabn66-gif/ThreatFusion_mini_project.git` (`origin`)  
**Primary Branch:** `main`

Whenever Antigravity completes any coding task that creates, modifies, or deletes files in this ThreatFusion AI workspace, execute this workflow automatically **without waiting for the user to ask**:

1. **Inspect Changes (`git status`)**:
   - Run `git status --short` and `git branch --show-current` to detect all modified and newly created files.
   - **Never** overwrite, discard, `git checkout --`, or `git reset --hard` local user changes.

2. **Secret, Database & Artifact Guard**:
   - **NEVER** stage or commit `.env`, `.env.*` (except `.env.example` with empty secret values), API keys, passwords, credentials, runtime databases (`*.db`, `*.db-wal`, `*.db-shm`), temporary files (`_tmp*`, `_test_out*`, `*.log`), `node_modules/`, Python virtual environments (`venv/`, `.venv/`), or unnecessary generated artifacts (`__pycache__/`, `.pytest_cache/`, `frontend/dist/`).
   - **NEVER** blindly run `git add .` — always stage only the intended source-code, test, and documentation files (`git add <explicit paths>`).

3. **Run Relevant Tests**:
   - Run the relevant backend (`pytest`), frontend (`npm run build`), and/or Chrome extension (`node chrome_extension/tests/extension_unit_test.mjs`) tests for all modified modules before committing.
   - If any test or build fails, **STOP** immediately — do not commit or push; report the failure to the user.

4. **Fetch & Safely Integrate Remote Changes**:
   - Run `git fetch origin main` to fetch the latest `origin/main` changes.
   - When working on `main`, if `origin/main` is ahead, safely integrate remote changes using `git pull --rebase origin main` without losing local work.
   - If merge/rebase conflicts occur, **STOP** immediately and report the conflicting files to the user.

5. **Commit & Push**:
   - Generate a clear, meaningful commit message describing the completed task.
   - Commit the staged changes (`git commit -m "..."`).
   - Push completed, tested changes to `origin/main` (or the active feature branch when explicitly working on a feature branch).
   - **NEVER** use `git push --force` or `git push -f`.
   - **Preserve Pull Request & Branch History**: Never automatically merge or delete feature branches; keep existing PR history intact.
   - If authentication fails or the push is rejected, **STOP** and report the exact error and remediation steps.

6. **Report**:
   - Include the modified files, test results, commit message, commit hash, and remote branch push confirmation in the final response.

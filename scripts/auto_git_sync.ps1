# Safe background Git auto-commit & push watcher for ThreatFusion AI.
# Watches for manual or agent edits and pushes to origin/main without force-pushing or committing secrets.

param(
    [int]$IntervalSeconds = 15,
    [string]$Branch = "main"
)

$ErrorActionPreference = "Continue"

function Get-SafeChangedFiles {
    $lines = git status --porcelain
    $safe = @()
    foreach ($line in $lines) {
        if (-not $line -or $line.Length -lt 4) { continue }
        $path = $line.Substring(3).Trim().Trim('"')
        # Handle renames "old -> new"
        if ($path -match " -> ") {
            $path = ($path -split " -> ")[-1].Trim('"')
        }
        # Never auto-commit secrets, logs, SQLite WAL/runtime DBs, or temp debug files
        if ($path -match '(^|[\\/])\.env($|\.(?!example$))' -or
            $path -match '\.log$' -or
            $path -match '\.db(-wal|-shm)?$' -or
            $path -match '^_tmp' -or
            $path -match '^_test_out') {
            continue
        }
        $safe += $path
    }
    return $safe
}

Write-Output "[auto-git-sync] Watching branch '$Branch' every ${IntervalSeconds}s..."

while ($true) {
    try {
        $files = Get-SafeChangedFiles
        if ($files.Count -gt 0) {
            foreach ($f in $files) {
                git add -- "$f" | Out-Null
            }
            $staged = git diff --cached --name-only
            if ($staged) {
                $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
                $msg = "Auto-sync: update $($staged.Count) file(s) ($ts)"
                git commit -m $msg | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    git push origin $Branch
                    if ($LASTEXITCODE -eq 0) {
                        Write-Output "[auto-git-sync] Pushed '$msg' to origin/$Branch"
                    } else {
                        Write-Warning "[auto-git-sync] Push to origin/$Branch failed (exit $LASTEXITCODE). Not force-pushing."
                    }
                }
            }
        }
    } catch {
        Write-Warning "[auto-git-sync] Error: $($_.Exception.Message)"
    }
    Start-Sleep -Seconds $IntervalSeconds
}

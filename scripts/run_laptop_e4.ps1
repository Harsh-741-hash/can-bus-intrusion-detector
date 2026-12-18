param(
    [string]$Target = "canpi.local:5555",
    [int]$Runs = 20,
    [double]$Duration = 60,
    [double]$AttackStart = 10,
    [double]$AttackEnd = 30,
    [string[]]$Scenarios = @("spoof", "fuzz", "flood", "replay", "suspension"),
    [double]$PauseBetweenRunsSec = 2.0
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$AttackerScript = Join-Path $RepoRoot "attacker\attacker.py"

foreach ($scenario in $Scenarios) {
    for ($i = 1; $i -le $Runs; $i++) {
        $runId = "E4_{0}_{1:D2}" -f $scenario, $i
        Write-Host "[$runId] Launching --mode udp -> $Target ..."
        python $AttackerScript `
            --mode udp `
            --target $Target `
            --experiment E4 `
            --scenario $scenario `
            --run-id $runId `
            --duration $Duration `
            --attack-start $AttackStart `
            --attack-end $AttackEnd `
            --seed (1000 + $i)

        if ($LASTEXITCODE -ne 0) {
            throw "Attacker failed on $runId with exit code $LASTEXITCODE"
        }
        if ($PauseBetweenRunsSec -gt 0) {
            Start-Sleep -Seconds $PauseBetweenRunsSec
        }
    }
}

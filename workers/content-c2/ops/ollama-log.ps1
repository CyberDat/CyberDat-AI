# A new server.log for every start of Ollama. The old one gets the time of its last line as its name (server-20270101-090512.log), the five
# newest of these stay. Called by ollama-serve.cmd before Ollama starts. Files with other names, such as server-1.log of the tray app, are
# not touched. A log that cannot be renamed stops nothing: then it is written on.
param([string]$Dir = (Join-Path $env:LOCALAPPDATA 'Ollama'), [int]$Keep = 5)
$log = Join-Path $Dir 'server.log'
try {
    if ((Test-Path -LiteralPath $log) -and (Get-Item -LiteralPath $log).Length -gt 0) {
        $t = (Get-Item -LiteralPath $log).LastWriteTime
        while (Test-Path -LiteralPath (Join-Path $Dir ('server-{0:yyyyMMdd-HHmmss}.log' -f $t))) { $t = $t.AddSeconds(1) }
        Rename-Item -LiteralPath $log -NewName ('server-{0:yyyyMMdd-HHmmss}.log' -f $t) -ErrorAction Stop
    }
    Get-ChildItem -LiteralPath $Dir -File | Where-Object { $_.Name -match '^server-\d{8}-\d{6}\.log$' } |
        Sort-Object Name -Descending | Select-Object -Skip $Keep | Remove-Item -Force -ErrorAction Stop
} catch { "log not renewed: $($_.Exception.GetType().Name)" }
exit 0

# SecPatch Sentinel - PowerShell Launcher
Set-Location -Path $PSScriptRoot
Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host "  SecPatch Sentinel — Patch Operations Simulator (Demo Mode)" -ForegroundColor Cyan
Write-Host "====================================================================" -ForegroundColor Cyan
Write-Host ""

try {
    if (Get-Command py -ErrorAction SilentlyContinue) {
        py main.py
    } elseif (Get-Command python -ErrorAction SilentlyContinue) {
        python main.py
    } else {
        Write-Host "[!] Neither 'py' nor 'python' was found in PATH." -ForegroundColor Red
        Write-Host "[!] Please install Python 3.8+ from https://www.python.org/ or Microsoft Store." -ForegroundColor Yellow
        Read-Host -Prompt "Press Enter to exit"
    }
} catch {
    Write-Host "[!] Failed to execute application: $_" -ForegroundColor Red
    Read-Host -Prompt "Press Enter to exit"
}

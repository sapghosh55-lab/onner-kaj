param(
    [int]$Port = 8501,
    [switch]$LocalOnly
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

$PythonExe = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    Write-Error "Virtual environment not found at $PythonExe. Create .venv and install requirements.txt first."
    exit 1
}

# Initialize SQLite WAL database and check Host account setup
& $PythonExe -c "from modules.database import init_db, has_user_with_role; init_db(); print('HOST_READY=' + str(has_user_with_role('admin')))" | ForEach-Object {
    if ($_ -eq "HOST_READY=False") {
        Write-Warning "No Host (admin) account found yet. Run: .\.venv\Scripts\python.exe setup_host.py"
    }
}

$BindAddress = "127.0.0.1"
if (-not $LocalOnly) {
    $TailscaleCmd = Get-Command tailscale -ErrorAction SilentlyContinue
    if (-not $TailscaleCmd) {
        $DefaultTsPath = "C:\Program Files\Tailscale\tailscale.exe"
        if (Test-Path $DefaultTsPath) {
            $TailscaleCmd = Get-Command $DefaultTsPath
        }
    }

    if ($TailscaleCmd) {
        try {
            $TsIp = (& $TailscaleCmd.Source ip -4 2>$null | Select-Object -First 1).Trim()
            if ($TsIp -match '^\d{1,3}(\.\d{1,3}){3}$') {
                $BindAddress = $TsIp
            }
        } catch {
            # Fall back to 127.0.0.1 if Tailscale is not connected yet
        }
    }
}

Write-Host ""
Write-Host "=== Blockchain EHR Host Server ===" -ForegroundColor Cyan
if ($BindAddress -eq "127.0.0.1") {
    if ($LocalOnly) {
        Write-Host "Mode: Localhost only" -ForegroundColor Yellow
    } else {
        Write-Warning "Tailscale IPv4 was not detected. Binding safely to 127.0.0.1 only (not 0.0.0.0)."
        Write-Host "To allow Patient/Doctor/Auditor devices over Tailscale, sign in to Tailscale on this Host and restart this script." -ForegroundColor Yellow
    }
} else {
    Write-Host "Mode: Private Tailscale Network (NOT exposed to public internet)" -ForegroundColor Green
    Write-Host "Share this private URL with Patient, Doctor, and Auditor browsers:" -ForegroundColor Green
}
Write-Host "  http://${BindAddress}:${Port}" -ForegroundColor White
Write-Host "Keep this Host computer powered on and online while other users are connected." -ForegroundColor Yellow
Write-Host ""

& $PythonExe -m streamlit run streamlit_app.py `
    --server.address $BindAddress `
    --server.port $Port `
    --server.headless true `
    --browser.gatherUsageStats false

param(
    [string]$Version = "0.1.0",
    [string]$PythonExe = "",
    [switch]$SkipOneFile,
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

try {
    $CleanVersion = $Version.TrimStart("v")
    if (-not $PythonExe) {
        $VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"
        if (Test-Path $VenvPy) {
            $PythonExe = $VenvPy
        } else {
            $PythonExe = "python"
        }
    }

    Write-Host "Using Python: $PythonExe"
    & $PythonExe -m PyInstaller --version | Out-Null

    $SrcDir = Join-Path $RepoRoot "src"
    $EntryScript = Join-Path $RepoRoot "src\betche_ui\app.py"
    $BuildDir = Join-Path $RepoRoot "build"

    $CommonArgs = @(
        "--noconfirm",
        "--clean",
        "--windowed",
        "--paths", $SrcDir,
        "--specpath", $BuildDir,
        "--collect-all", "capstone",
        "--collect-submodules", "betche_core",
        "--collect-submodules", "betche_ui",
        "--exclude-module", "PySide6.QtWebEngineCore",
        "--exclude-module", "PySide6.QtWebEngineWidgets",
        "--exclude-module", "PySide6.QtPdf",
        "--exclude-module", "PySide6.QtQml",
        "--exclude-module", "PySide6.QtQuick",
        "--exclude-module", "PySide6.Qt3DCore"
    )

    Write-Host "=== Building BetChe (--onedir) ==="
    & $PythonExe -m PyInstaller @CommonArgs --onedir --name BetChe $EntryScript
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller --onedir build failed" }

    $OneDirExe = Join-Path $RepoRoot "dist\BetChe\BetChe.exe"
    if (-not (Test-Path $OneDirExe)) { throw "Missing $OneDirExe" }

    Write-Host "Smoke testing $OneDirExe ..."
    $env:QT_QPA_PLATFORM = "offscreen"
    & $OneDirExe --smoke-test
    if ($LASTEXITCODE -ne 0) { throw "Smoke test failed for $OneDirExe" }

    $ZipOut = Join-Path $RepoRoot "dist\BetChe-v$CleanVersion-win64.zip"
    if (Test-Path $ZipOut) { Remove-Item $ZipOut -Force }
    Compress-Archive -Path (Join-Path $RepoRoot "dist\BetChe\*") -DestinationPath $ZipOut -Force
    Write-Host "Created portable zip: $ZipOut"

    if (-not $SkipOneFile) {
        Write-Host "=== Building standalone single-file executable (--onefile) ==="
        $SingleName = "BetChe-v$CleanVersion-win64"
        & $PythonExe -m PyInstaller @CommonArgs --onefile --name $SingleName $EntryScript
        if ($LASTEXITCODE -ne 0) { throw "PyInstaller --onefile build failed" }

        $OneFileExe = Join-Path $RepoRoot "dist\$SingleName.exe"
        if (-not (Test-Path $OneFileExe)) { throw "Missing $OneFileExe" }
        Write-Host "Smoke testing $OneFileExe ..."
        & $OneFileExe --smoke-test
        if ($LASTEXITCODE -ne 0) { throw "Smoke test failed for $OneFileExe" }
        Write-Host "Created standalone exe: $OneFileExe"
    }

    if (-not $SkipInstaller) {
        $IsccCmd = Get-Command iscc -ErrorAction SilentlyContinue
        $IsccPath = if ($IsccCmd) { $IsccCmd.Source } else {
            @(
                "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
                "C:\Program Files\Inno Setup 6\ISCC.exe"
            ) | Where-Object { Test-Path $_ } | Select-Object -First 1
        }
        if ($IsccPath) {
            Write-Host "=== Building Inno Setup installer with $IsccPath ==="
            & $IsccPath "/DAppVersion=$CleanVersion" (Join-Path $RepoRoot "packaging\BetChe.iss")
            if ($LASTEXITCODE -ne 0) { throw "Inno Setup build failed" }
        } else {
            Write-Host "Inno Setup (ISCC.exe) not installed locally; skipping Setup .exe (handled in GitHub Actions release workflow)."
        }
    }
}
finally {
    Pop-Location
}

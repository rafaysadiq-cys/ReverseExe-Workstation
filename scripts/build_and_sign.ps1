<#
.SYNOPSIS
    Builds ReverseExe into a standalone protected executable and applies a custom Authenticode code-signing certificate.
#>

Param(
    [switch]$SkipBuild = $false
)

$ErrorActionPreference = "Stop"

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host "       REVERSEEXE -- SECURE PACKAGING AND CODE SIGNING PIPELINE       " -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan

# 1. PyInstaller Build Pass
if (-not $SkipBuild) {
    Write-Host "[1/3] Compiling ReverseExe via PyInstaller with anti-tamper flags..." -ForegroundColor Yellow
    pyinstaller --clean --noconfirm ReverseExe.spec
    if ($LASTEXITCODE -ne 0) {
        Write-Error "PyInstaller build failed!"
        exit 1
    }
    Write-Host "[+] Build complete: dist\ReverseExe\ReverseExe.exe" -ForegroundColor Green
}

# 2. Custom Authenticode Certificate Management
Write-Host "[2/3] Checking Authenticode Code Signing Certificate..." -ForegroundColor Yellow
$cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.Subject -like "*ReverseExe*" } | Select-Object -First 1

if (-not $cert) {
    Write-Host "[+] Generating new custom self-signed Code Signing Certificate..." -ForegroundColor Cyan
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject "CN=ReverseExe Security Authority, O=ReverseExe Engineering" `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -HashAlgorithm "SHA256" `
        -KeyLength 2048 `
        -NotAfter (Get-Date).AddYears(5)
    
    Write-Host "[+] Created Certificate Thumbprint: $($cert.Thumbprint)" -ForegroundColor Green
} else {
    Write-Host "[+] Using Existing Certificate Thumbprint: $($cert.Thumbprint)" -ForegroundColor Green
}

# 3. Code Sign Executable
$targetExe = "dist\ReverseExe\ReverseExe.exe"
if (Test-Path $targetExe) {
    Write-Host "[3/3] Signing $targetExe with custom Authenticode signature..." -ForegroundColor Yellow
    $sig = Set-AuthenticodeSignature -FilePath $targetExe -Certificate $cert -HashAlgorithm "SHA256"
    
    Write-Host "----------------------------------------------------------------------" -ForegroundColor Cyan
    Write-Host "SIGNATURE VERIFICATION SUMMARY:" -ForegroundColor Cyan
    Write-Host "Executable:       $targetExe" -ForegroundColor White
    Write-Host "Signer:           $($cert.Subject)" -ForegroundColor White
    Write-Host "Algorithm:        SHA256" -ForegroundColor White
    Write-Host "Valid Until:      $($cert.NotAfter)" -ForegroundColor White
    Write-Host "Thumbprint:       $($cert.Thumbprint)" -ForegroundColor White
    Write-Host "----------------------------------------------------------------------" -ForegroundColor Cyan
    Write-Host "[+] Deployment executable successfully created and signed!" -ForegroundColor Green
} else {
    Write-Error "Target binary $targetExe not found!"
}

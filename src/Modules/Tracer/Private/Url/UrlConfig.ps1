function Show-UrlScansGuide {
    [CmdletBinding()]
    param (
        [hashtable]$ChaStyle = @{}
    )

    Write-Host "    Cara mendapatkan API Key URLScans:" @ChaStyle
    Write-Host "    1. Daftar atau login di https://urlscans.com" @ChaStyle
    Write-Host "    2. Buka halaman Dashboard / API Keys di akun Anda" @ChaStyle
    Write-Host "    3. Buat API Key baru, lalu salin key tersebut`n" @ChaStyle
}

function Get-UrlScanConfig {
    [CmdletBinding()]
    param (
        [string]$ScriptRoot,

        [Parameter(Mandatory = $true)]
        [hashtable]$Styles
    )

    $chaStyle = $Styles.Cha
    $penStyle = $Styles.Pen

    $srcRoot = if (-not [string]::IsNullOrWhiteSpace($ScriptRoot)) { $ScriptRoot } else { $PWD.Path }
    while ($srcRoot -and -not ((Test-Path (Join-Path $srcRoot "Support")) -and (Test-Path (Join-Path $srcRoot "Runtime")))) {
        $srcRoot = Split-Path -Parent $srcRoot
    }

    if ([string]::IsNullOrWhiteSpace($srcRoot)) {
        Write-Host "[!] Direktori root 'src' (Support & Runtime) tidak ditemukan." @penStyle
        return $null
    }

    $envFilePath  = [System.IO.Path]::Combine($srcRoot, 'Support', '.env')
    $setEnvScript = [System.IO.Path]::Combine($srcRoot, 'Runtime', 'SetEnv.ps1')
    if (Test-Path $setEnvScript) {
        . $setEnvScript
    }

    if (-not (Test-Path $envFilePath)) {
        Write-Host "[!] File Support\.env belum ditemukan." @penStyle
        Show-UrlScansGuide -ChaStyle $chaStyle
        $null = setEnv -KeyName 'URLSCANS_API_KEY' -EnvPath $envFilePath
    }

    if (Test-Path $envFilePath) {
        foreach ($line in [System.IO.File]::ReadAllLines($envFilePath)) {
            if ($line -match '^\s*([^#=]+?)\s*=\s*(.*)$') {
                $k = $matches[1].Trim()
                $v = ($matches[2].Trim() -replace '^["'']+|["'']+$', '').Trim()
                [System.Environment]::SetEnvironmentVariable($k, $v, 'Process')
            }
        }

        if ([string]::IsNullOrWhiteSpace($env:URLSCANS_API_KEY)) {
            Write-Host "[!] URLSCANS_API_KEY belum diatur di dalam Support\.env." @penStyle
            Show-UrlScansGuide -ChaStyle $chaStyle
            $null = setEnv -KeyName 'URLSCANS_API_KEY' -EnvPath $envFilePath
        }
    }

    $apiKey = $env:URLSCANS_API_KEY
    if ([string]::IsNullOrWhiteSpace($apiKey)) {
        return $null
    }

    return @{
        ApiKey      = $apiKey
        EnvFilePath = $envFilePath
    }
}
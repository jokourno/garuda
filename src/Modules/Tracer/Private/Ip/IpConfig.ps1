function Show-AbuseIpGuide {
    [CmdletBinding()]
    param (
        [hashtable]$ChaStyle = @{}
    )

    Write-Host "    Cara mendapatkan API Key AbuseIPDB:" @ChaStyle
    Write-Host "    1. Daftar atau login di https://www.abuseipdb.com/login" @ChaStyle
    Write-Host "    2. Buka menu Account -> tab API (https://www.abuseipdb.com/account/api)" @ChaStyle
    Write-Host "    3. Klik 'Create Key', beri nama (misal: Garuda), lalu salin API Key yang muncul`n" @ChaStyle
}

function Get-AbuseIpConfig {
    [CmdletBinding()]
    param (
        [string]$ScriptRoot,

        [Parameter(Mandatory = $true)]
        [hashtable]$Styles
    )

    $chaStyle = $Styles.Cha
    $penStyle = $Styles.Pen

    # Telusuri ke atas dari Private\Ip hingga menemukan folder root 'src'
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

    # 1. Jika Support\.env belum ada -> createEnv via setEnv
    if (-not (Test-Path $envFilePath)) {
        Write-Host "[!] File Support\.env belum ditemukan." @penStyle
        Show-AbuseIpGuide -ChaStyle $chaStyle
        $null = setEnv -KeyName 'ABUSEIPDB_API_KEY' -EnvPath $envFilePath
    }

    # 2. Jika Support\.env ada -> muat isinya; jika key kosong -> updateEnv via setEnv
    if (Test-Path $envFilePath) {
        foreach ($line in [System.IO.File]::ReadAllLines($envFilePath)) {
            if ($line -match '^\s*([^#=]+?)\s*=\s*(.*)$') {
                $k = $matches[1].Trim()
                $v = ($matches[2].Trim() -replace '^["'']+|["'']+$', '').Trim()
                [System.Environment]::SetEnvironmentVariable($k, $v, 'Process')
            }
        }

        if ([string]::IsNullOrWhiteSpace($env:ABUSEIPDB_API_KEY)) {
            Write-Host "[!] ABUSEIPDB_API_KEY belum diatur di dalam Support\.env." @penStyle
            Show-AbuseIpGuide -ChaStyle $chaStyle
            $null = setEnv -KeyName 'ABUSEIPDB_API_KEY' -EnvPath $envFilePath
        }
    }

    $apiKey = $env:ABUSEIPDB_API_KEY
    if ([string]::IsNullOrWhiteSpace($apiKey)) {
        return $null
    }

    return @{
        ApiKey      = $apiKey
        EnvFilePath = $envFilePath
    }
}
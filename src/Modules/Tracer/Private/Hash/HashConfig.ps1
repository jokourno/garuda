function Show-VirusTotalGuide {
    [CmdletBinding()]
    param (
        [hashtable]$ChaStyle = @{}
    )

    Write-Host "    Cara mendapatkan API Key VirusTotal:" @ChaStyle
    Write-Host "    1. Daftar atau login di https://www.virustotal.com" @ChaStyle
    Write-Host "    2. Klik ikon profil di pojok kanan atas -> pilih 'API key' (https://www.virustotal.com/gui/my-apikey)" @ChaStyle
    Write-Host "    3. Salin 'Your API key' yang tertera`n" @ChaStyle
}

function Get-HashConfig {
    [CmdletBinding()]
    param (
        [string]$ScriptRoot,

        [Parameter(Mandatory = $true)]
        [hashtable]$Styles
    )

    $cha = $Styles.Cha
    $pen = $Styles.Pen

    $srcRoot = if (-not [string]::IsNullOrWhiteSpace($ScriptRoot)) { $ScriptRoot } else { $PWD.Path }
    while ($srcRoot -and -not ((Test-Path (Join-Path $srcRoot "Support")) -and (Test-Path (Join-Path $srcRoot "Runtime")))) {
        $srcRoot = Split-Path -Parent $srcRoot
    }

    if ([string]::IsNullOrWhiteSpace($srcRoot)) {
        Write-Host "[!] Direktori root 'src' (Support & Runtime) tidak ditemukan." @pen
        return $null
    }

    $envFilePath  = [System.IO.Path]::Combine($srcRoot, 'Support', '.env')
    $setEnvScript = [System.IO.Path]::Combine($srcRoot, 'Runtime', 'SetEnv.ps1')
    if (Test-Path $setEnvScript) {
        . $setEnvScript
    }

    if (-not (Test-Path $envFilePath)) {
        Write-Host "[!] File Support\.env belum ditemukan." @pen
        Show-VirusTotalGuide -ChaStyle $cha
        $null = setEnv -KeyName 'VT_API_KEY' -EnvPath $envFilePath
    }

    if (Test-Path $envFilePath) {
        foreach ($line in [System.IO.File]::ReadAllLines($envFilePath)) {
            if ($line -match '^\s*([^#=]+?)\s*=\s*(.*)$') {
                $k = $matches[1].Trim()
                $v = ($matches[2].Trim() -replace '^["'']+|["'']+$', '').Trim()
                [System.Environment]::SetEnvironmentVariable($k, $v, 'Process')
            }
        }

        if ([string]::IsNullOrWhiteSpace($env:VT_API_KEY)) {
            Write-Host "[!] VT_API_KEY belum diatur di dalam Support\.env." @pen
            Show-VirusTotalGuide -ChaStyle $cha
            $null = setEnv -KeyName 'VT_API_KEY' -EnvPath $envFilePath
        }
    }

    $vtApiKey = $env:VT_API_KEY
    if ([string]::IsNullOrWhiteSpace($vtApiKey)) {
        return $null
    }

    return @{
        ApiKey      = $vtApiKey
        EnvFilePath = $envFilePath
    }
}
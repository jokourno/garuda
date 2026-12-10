function Show-AbuseIpGuide {
    [CmdletBinding()]
    param (
        [hashtable]$ChaStyle = @{}
    )

    Write-Host "    How to get AbuseIPDB API Key:" @ChaStyle
    Write-Host "    1. Sign Up or login at abuseipdb.com" @ChaStyle
    Write-Host "    2. Open the Account menu -> API tab (abuseipdb.com/account/api/keys)" @ChaStyle
    Write-Host "    3. Click 'Create Key', give it a name (eg: Garuda), then copy the API Key that appears`n" @ChaStyle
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

    $srcRoot = if (-not [string]::IsNullOrWhiteSpace($ScriptRoot)) { $ScriptRoot } else { $PWD.Path }
    while ($srcRoot -and -not ((Test-Path (Join-Path $srcRoot "Support")) -and (Test-Path (Join-Path $srcRoot "Runtime")))) {
        $srcRoot = Split-Path -Parent $srcRoot
    }

    if ([string]::IsNullOrWhiteSpace($srcRoot)) {
        Write-Host "[!] The root directory 'src' (Support & Runtime) was not found." @penStyle
        return $null
    }

    $envFilePath  = [System.IO.Path]::Combine($srcRoot, 'Support', '.env')
    $setEnvScript = [System.IO.Path]::Combine($srcRoot, 'Runtime', 'SetEnv.ps1')
    if (Test-Path $setEnvScript) {
        . $setEnvScript
    }

    if (-not (Test-Path $envFilePath)) {
        Write-Host "[!] The .env support file has not been found.." @penStyle
        Show-AbuseIpGuide -ChaStyle $chaStyle
        $null = setEnv -KeyName 'ABUSEIPDB_API_KEY' -EnvPath $envFilePath
    }

    if (Test-Path $envFilePath) {
        foreach ($line in [System.IO.File]::ReadAllLines($envFilePath)) {
            if ($line -match '^\s*([^#=]+?)\s*=\s*(.*)$') {
                $k = $matches[1].Trim()
                $v = ($matches[2].Trim() -replace '^["'']+|["'']+$', '').Trim()
                [System.Environment]::SetEnvironmentVariable($k, $v, 'Process')
            }
        }

        if ([string]::IsNullOrWhiteSpace($env:ABUSEIPDB_API_KEY)) {
            Write-Host "[!] ABUSEIPDB_API_KEY has not been set in Support\.env." @penStyle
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
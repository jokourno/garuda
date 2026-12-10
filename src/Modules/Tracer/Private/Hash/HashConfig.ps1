function Show-VirusTotalGuide {
    [CmdletBinding()]
    param (
        [hashtable]$ChaStyle = @{}
    )

    Write-Host "    How to obtain a VirusTotal API Key:" @ChaStyle
    Write-Host "    1. Sign up or Sign in at virustotal.com" @ChaStyle
    Write-Host "    2. Click the profile icon in the top-right corner -> select 'API key' (virustotal.com/gui/user/<username>/apikey)" @ChaStyle
    Write-Host "    3. Copy the 'Your API key' listed`n" @ChaStyle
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
        Write-Host "[!] The root directory 'src' (Support & Runtime) was not found." @pen
        return $null
    }

    $envFilePath  = [System.IO.Path]::Combine($srcRoot, 'Support', '.env')
    $setEnvScript = [System.IO.Path]::Combine($srcRoot, 'Runtime', 'SetEnv.ps1')
    if (Test-Path $setEnvScript) {
        . $setEnvScript
    }

    if (-not (Test-Path $envFilePath)) {
        Write-Host "[!] The .env support file has not been found." @pen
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
            Write-Host "[!] VT_API_KEY has not been set in Support\.env." @pen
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
function Show-UrlScansGuide {
    [CmdletBinding()]
    param (
        [hashtable]$ChaStyle = @{}
    )

    Write-Host "    How to obtain a URLScans API Key:" @ChaStyle
    Write-Host "    1. Sign Up or login at urlscans.com" @ChaStyle
    Write-Host "    2. Go to the API tab" @ChaStyle
    Write-Host "    3. Create a new API Key, then copy the key`n" @ChaStyle
}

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

function Get-UrlScanConfig {
    [CmdletBinding()]
    param (
        [string]$ScriptRoot,

        [Parameter(Mandatory = $true)]
        [hashtable]$Styles
    )

    $chaStyle =$Styles.Cha
    $penStyle =$Styles.Pen

    $srcRoot = if (-not [string]::IsNullOrWhiteSpace($ScriptRoot)) { $ScriptRoot } else {$PWD.Path }
    while (-not [string]::IsNullOrWhiteSpace($srcRoot)) {
        $hasSupport = Test-Path -LiteralPath ([System.IO.Path]::Combine($srcRoot, 'Support')) -PathType Container
        $hasRuntime = Test-Path -LiteralPath ([System.IO.Path]::Combine($srcRoot, 'Runtime')) -PathType Container
        if ($hasSupport -and$hasRuntime) { break }

        $parent = Split-Path -Parent $srcRoot
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent -eq$srcRoot) {
            $srcRoot =$null
            break
        }
        $srcRoot =$parent
    }

    if ([string]::IsNullOrWhiteSpace($srcRoot)) {
        Write-Host "[!] The root directory 'src' (Support & Runtime) was not found." @penStyle
        return $null
    }

    $envRelLabel  = [System.IO.Path]::Combine('Support', '.env')
    $envFilePath  = [System.IO.Path]::Combine($srcRoot, 'Support', '.env')
    $setEnvScript = [System.IO.Path]::Combine($srcRoot, 'Runtime', 'SetEnv.ps1')
    if (Test-Path -LiteralPath $setEnvScript -PathType Leaf) {
        . $setEnvScript
    }

    $hasSetEnv      =$null -ne (Get-Command -Name 'setEnv' -ErrorAction SilentlyContinue)
    $promptedForEnv =$false

    if (-not (Test-Path -LiteralPath $envFilePath -PathType Leaf)) {
        Write-Host "[!] The .env support file has not been found." @penStyle
        if ($hasSetEnv) {
            Show-UrlScansGuide -ChaStyle $chaStyle
            $null = setEnv -KeyName 'URLSCANS_API_KEY' -EnvPath $envFilePath
            $promptedForEnv =$true
        }
    }

    if (Test-Path -LiteralPath $envFilePath -PathType Leaf) {
        foreach ($line in [System.IO.File]::ReadAllLines($envFilePath, [System.Text.Encoding]::UTF8)) {
            $trimmedLine =$line.Trim()
            if ([string]::IsNullOrWhiteSpace($trimmedLine) -or$trimmedLine.StartsWith('#')) { continue }
            if ($trimmedLine -match '\A(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\z') {
                $k =$Matches[1]
                if ($k -notin @('URLSCANS_API_KEY', 'VT_API_KEY')) { continue }

                $rawVal =$Matches[2].Trim()
                $v = if ($rawVal -match '\A"([^"]*)"\s*(?:#.*)?\z') {
                    $Matches[1]
                }
                elseif ($rawVal -match "\A'([^']*)'\s*(?:#.*)?\z") {
                    $Matches[1]
                }
                else {
                    ($rawVal -replace '\s+#.*\z', '').Trim()
                }

                if (-not [string]::IsNullOrWhiteSpace($v)) {
                    [System.Environment]::SetEnvironmentVariable($k,$v, 'Process')
                }
            }
        }

        if ([string]::IsNullOrWhiteSpace($env:URLSCANS_API_KEY) -and -not$promptedForEnv) {
            Write-Host "[!] URLSCANS_API_KEY has not been set in $envRelLabel." @penStyle
            if ($hasSetEnv) {
                Show-UrlScansGuide -ChaStyle $chaStyle
                $null = setEnv -KeyName 'URLSCANS_API_KEY' -EnvPath $envFilePath
            }
        }
    }

    $apiKey =$env:URLSCANS_API_KEY
    if ([string]::IsNullOrWhiteSpace($apiKey)) {
        return $null
    }

    $vtApiKey = if (-not [string]::IsNullOrWhiteSpace($env:VT_API_KEY)) {$env:VT_API_KEY.Trim() } else { '' }

    return @{
        ApiKey       = $apiKey.Trim()
        VtApiKey     = $vtApiKey
        EnvFilePath  = $envFilePath
        SetEnvScript = $setEnvScript
    }
}
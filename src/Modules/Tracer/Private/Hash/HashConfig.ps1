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
    while (-not [string]::IsNullOrWhiteSpace($srcRoot)) {
        $hasSupport = Test-Path -LiteralPath ([System.IO.Path]::Combine($srcRoot, 'Support')) -PathType Container
        $hasRuntime = Test-Path -LiteralPath ([System.IO.Path]::Combine($srcRoot, 'Runtime')) -PathType Container
        if ($hasSupport -and $hasRuntime) { break }

        $parent = Split-Path -Parent $srcRoot
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent -eq $srcRoot) {
            $srcRoot = $null
            break
        }
        $srcRoot = $parent
    }

    # [PERUBAHAN] Prioritaskan $env:VT_API_KEY sebelum memvalidasi Support/Runtime dan membaca .env
    $envFilePath  = if (-not [string]::IsNullOrWhiteSpace($srcRoot)) { [System.IO.Path]::Combine($srcRoot, 'Support', '.env') } else { $null }
    $setEnvScript = if (-not [string]::IsNullOrWhiteSpace($srcRoot)) { [System.IO.Path]::Combine($srcRoot, 'Runtime', 'SetEnv.ps1') } else { $null }

    if (-not [string]::IsNullOrWhiteSpace($env:VT_API_KEY)) {
        return @{
            ApiKey       = $env:VT_API_KEY.Trim()
            EnvFilePath  = $envFilePath
            SetEnvScript = $setEnvScript
        }
    }

    if ([string]::IsNullOrWhiteSpace($srcRoot)) {
        Write-Host "[!] The root directory 'src' (Support & Runtime) was not found." @pen
        return $null
    }

    $envRelLabel = [System.IO.Path]::Combine('Support', '.env')
    if (Test-Path -LiteralPath $setEnvScript -PathType Leaf) {
        . $setEnvScript
    }

    $hasSetEnv = $null -ne (Get-Command -Name 'setEnv' -ErrorAction SilentlyContinue)

    if (-not (Test-Path -LiteralPath $envFilePath -PathType Leaf)) {
        Write-Host "[!] The .env support file has not been found." @pen
        if ($hasSetEnv) {
            Show-VirusTotalGuide -ChaStyle $cha
            $null = setEnv -KeyName 'VT_API_KEY' -EnvPath $envFilePath
        }
    }

    if (Test-Path -LiteralPath $envFilePath -PathType Leaf) {
        foreach ($line in [System.IO.File]::ReadAllLines($envFilePath, [System.Text.Encoding]::UTF8)) {
            $trimmedLine = $line.Trim()
            if ([string]::IsNullOrWhiteSpace($trimmedLine) -or $trimmedLine.StartsWith('#')) { continue }
            if ($trimmedLine -match '\A(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\z') {
                $k = $Matches[1]
                if ($k -ne 'VT_API_KEY') { continue }

                $rawVal = $Matches[2].Trim()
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
                    [System.Environment]::SetEnvironmentVariable($k, $v, 'Process')
                }
            }
        }

        if ([string]::IsNullOrWhiteSpace($env:VT_API_KEY)) {
            Write-Host "[!] VT_API_KEY has not been set in $envRelLabel." @pen
            if ($hasSetEnv) {
                Show-VirusTotalGuide -ChaStyle $cha
                $null = setEnv -KeyName 'VT_API_KEY' -EnvPath $envFilePath
            }
        }
    }

    $vtApiKey = $env:VT_API_KEY
    if ([string]::IsNullOrWhiteSpace($vtApiKey)) {
        return $null
    }

    return @{
        ApiKey       = $vtApiKey.Trim()
        EnvFilePath  = $envFilePath
        SetEnvScript = $setEnvScript
    }
}
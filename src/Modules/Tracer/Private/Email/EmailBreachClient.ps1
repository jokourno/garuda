function Get-IntelX {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Address,

        [string]$ApiKey = $env:INTELX_API_KEY,

        [string]$ScriptRoot = $PSScriptRoot,

        [hashtable]$Styles = @{ Cha = @{}; Pen = @{} }
    )

    $chaStyle = $Styles.Cha
    $penStyle = $Styles.Pen

    $srcRoot = if (-not [string]::IsNullOrWhiteSpace($ScriptRoot)) { $ScriptRoot } else { $PWD.Path }
    while ($srcRoot -and -not ((Test-Path (Join-Path $srcRoot "Support")) -and (Test-Path (Join-Path $srcRoot "Runtime")))) {
        $srcRoot = Split-Path -Parent $srcRoot
    }

    if ([string]::IsNullOrWhiteSpace($srcRoot)) {
        return [PSCustomObject]@{
            Source   = 'IntelligenceX'
            Status   = 'Error'
            Count    = 0
            Findings = @()
            Error    = "The root directory 'src' was not found"
        }
    }

    $envFilePath  = [System.IO.Path]::Combine($srcRoot, 'Support', '.env')
    $setEnvScript = [System.IO.Path]::Combine($srcRoot, 'Runtime', 'SetEnv.ps1')
    if (Test-Path $setEnvScript) { . $setEnvScript }

    $showIntelxGuide = {
        Write-Host "    How to obtain an Intelligence X API Key:" @chaStyle
        Write-Host "    1. Sign up or login at https://intelx.io" @chaStyle
        Write-Host "    2. Open the Account menu -> tab Developer / API (intelx.io/account?tab=developer)" @chaStyle
        Write-Host "    3. Copy your API Key`n" @chaStyle
    }

    if ([string]::IsNullOrWhiteSpace($ApiKey) -and -not (Test-Path $envFilePath)) {
        Write-Host "    [!] The .env support file has not been found." @penStyle
        & $showIntelxGuide
        $null = setEnv -KeyName 'INTELX_API_KEY' -EnvPath $envFilePath
        $ApiKey = $env:INTELX_API_KEY
    }

    if (Test-Path $envFilePath) {
        foreach ($line in [System.IO.File]::ReadAllLines($envFilePath)) {
            if ($line -match '^\s*([^#=]+?)\s*=\s*(.*)$') {
                $k = $matches[1].Trim()
                $v = ($matches[2].Trim() -replace '^["'']+|["'']+$', '').Trim()
                [System.Environment]::SetEnvironmentVariable($k, $v, 'Process')
            }
        }

        if ([string]::IsNullOrWhiteSpace($env:INTELX_API_KEY)) {
            Write-Host "    
[!] INTELX_API_KEY has not been set in Support\.env." @penStyle
            & $showIntelxGuide
            $null = setEnv -KeyName 'INTELX_API_KEY' -EnvPath $envFilePath
        }

        $ApiKey = $env:INTELX_API_KEY
    }

    if ([string]::IsNullOrWhiteSpace($ApiKey)) {
        return [PSCustomObject]@{
            Source   = 'IntelligenceX'
            Status   = 'Skipped'
            Count    = 0
            Findings = @()
            Error    = 'INTELX_API_KEY not configured'
        }
    }

    $baseUrl = 'https://free.intelx.io'
    $headers = @{
        'x-key'        = $ApiKey.Trim()
        'Content-Type' = 'application/json'
    }

    $searchBody = @{
        term       = $Address
        maxresults = 10
        media      = 0
        sort       = 2
        terminate  = @()
    } | ConvertTo-Json -Compress

    $authAttempt = 0
    $maxAuthAttempts = 2

    while ($true) {
        try {
            $initResponse = Invoke-RestMethod -Uri "$baseUrl/intelligent/search" -Method Post -Headers $headers -Body $searchBody -TimeoutSec 10 -ErrorAction Stop

            if (-not $initResponse.id) {
                return [PSCustomObject]@{
                    Source   = 'IntelligenceX'
                    Status   = 'Error'
                    Count    = 0
                    Findings = @()
                    Error    = 'Failed to initialize search ID'
                }
            }

            $searchId = $initResponse.id
            $records  = @()

            for ($attempt = 1; $attempt -le 3; $attempt++) {
                Start-Sleep -Milliseconds 1200
                $resultResponse = Invoke-RestMethod -Uri "$baseUrl/intelligent/search/result?id=$searchId&limit=10" -Method Get -Headers $headers -TimeoutSec 10 -ErrorAction Stop

                if ($resultResponse.records -and $resultResponse.records.Count -gt 0) {
                    $records = @($resultResponse.records)
                    break
                }

                if ($resultResponse.status -eq 1 -or $resultResponse.status -eq 2) {
                    break
                }
            }

            try {
                Invoke-RestMethod -Uri "$baseUrl/intelligent/search/terminate?id=$searchId" -Method Get -Headers $headers -TimeoutSec 5 -ErrorAction SilentlyContinue | Out-Null
            }
            catch {}

            return [PSCustomObject]@{
                Source   = 'IntelligenceX'
                Status   = if ($records.Count -gt 0) { 'Exposed' } else { 'Clean' }
                Count    = $records.Count
                Findings = $records
                Error    = $null
            }
        }
        catch {
            $statusCode = $null
            if ($_.Exception.Response) {
                $statusCode = [int]$_.Exception.Response.StatusCode
            }

            if ($statusCode -eq 401 -and $authAttempt -lt $maxAuthAttempts) {
                $authAttempt++
                Write-Host "    [!] Gagal query Intelligence X: Invalid API Key (401)" @penStyle
                if (Get-Command -Name 'setEnv' -ErrorAction SilentlyContinue) {
                    & $showIntelxGuide
                    $isUpdated = setEnv -KeyName 'INTELX_API_KEY' -EnvPath $envFilePath
                    if ($isUpdated -and -not [string]::IsNullOrWhiteSpace($env:INTELX_API_KEY)) {
                        $ApiKey = $env:INTELX_API_KEY
                        $headers['x-key'] = $ApiKey.Trim()
                        continue
                    }
                }
            }

            $errMsg = if ($statusCode -eq 401) {
                'Invalid API Key (401)'
            }
            elseif ($statusCode -eq 402) {
                'Daily search credit exhausted (402)'
            }
            else {
                $_.Exception.Message
            }

            return [PSCustomObject]@{
                Source   = 'IntelligenceX'
                Status   = 'Error'
                Count    = 0
                Findings = @()
                Error    = $errMsg
            }
        }
    }
}

function Get-CavalierEmail {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Address
    )

    $encodedEmail = [System.Uri]::EscapeDataString($Address)
    $uri = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=$encodedEmail"

    try {
        $response = Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 10 -ErrorAction Stop
        $stealers = if ($response.stealers) { @($response.stealers) } else { @() }

        return [PSCustomObject]@{
            Source   = 'HudsonRock-Cavalier'
            Status   = if ($stealers.Count -gt 0) { 'Compromised' } else { 'Clean' }
            Count    = $stealers.Count
            Findings = $stealers
            Error    = $null
        }
    }
    catch {
        $statusCode = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { $null }
        if ($statusCode -eq 404) {
            return [PSCustomObject]@{ Source = 'HudsonRock-Cavalier'; Status = 'Clean'; Count = 0; Findings = @(); Error = $null }
        }
        return [PSCustomObject]@{ Source = 'HudsonRock-Cavalier'; Status = 'Error'; Count = 0; Findings = @(); Error = $_.Exception.Message }
    }
}

function Get-XposedOrNot {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Address
    )

    $encodedEmail = [System.Uri]::EscapeDataString($Address)
    $uri = "https://api.xposedornot.com/v1/check-email/$encodedEmail"

    try {
        $response = Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 10 -ErrorAction Stop
        $breaches = if ($response.breaches) { @($response.breaches[0]) } else { @() }

        return [PSCustomObject]@{
            Source   = 'XposedOrNot'
            Status   = if ($breaches.Count -gt 0) { 'Exposed' } else { 'Clean' }
            Count    = $breaches.Count
            Findings = $breaches
            Error    = $null
        }
    }
    catch {
        $statusCode = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { $null }
        if ($statusCode -eq 404) {
            return [PSCustomObject]@{ Source = 'XposedOrNot'; Status = 'Clean'; Count = 0; Findings = @(); Error = $null }
        }
        return [PSCustomObject]@{ Source = 'XposedOrNot'; Status = 'Error'; Count = 0; Findings = @(); Error = $_.Exception.Message }
    }
}
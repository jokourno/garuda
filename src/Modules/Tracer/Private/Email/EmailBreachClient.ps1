function Invoke-GarudaEmailHttp {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [string]$Method = 'GET',
        [hashtable]$Headers = @{},
        [string]$JsonBody = $null,
        [int]$TimeoutSec = 10
    )

    if ($null -eq $script:GarudaEmailHttpClient) {
        $handler = [System.Net.Http.SocketsHttpHandler]::new()
        $handler.PooledConnectionLifetime = [System.TimeSpan]::FromMinutes(2)
        $handler.AutomaticDecompression   = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate
        $client = [System.Net.Http.HttpClient]::new($handler)
        $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
        $client.MaxResponseContentBufferSize = 2MB
        $script:GarudaEmailHttpClient = $client
    }

    $req  = $null
    $cts  = $null
    $resp = $null
    try {
        $httpMethod = [System.Net.Http.HttpMethod]::new($Method.ToUpperInvariant())
        $req = [System.Net.Http.HttpRequestMessage]::new($httpMethod, $Uri)
        [void]$req.Headers.TryAddWithoutValidation('User-Agent', 'Garuda-OSINT/1.0')

        foreach ($key in $Headers.Keys) {
            if ($key -ieq 'Content-Type') { continue }
            [void]$req.Headers.TryAddWithoutValidation($key, [string]$Headers[$key])
        }

        if ($null -ne $JsonBody) {
            $req.Content = [System.Net.Http.StringContent]::new($JsonBody, [System.Text.Encoding]::UTF8, 'application/json')
        }

        $cts  = [System.Threading.CancellationTokenSource]::new([System.TimeSpan]::FromSeconds($TimeoutSec))
        $resp = $script:GarudaEmailHttpClient.SendAsync(
            $req,
            [System.Net.Http.HttpCompletionOption]::ResponseContentRead,
            $cts.Token
        ).GetAwaiter().GetResult()

        $body = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        return [PSCustomObject]@{
            StatusCode = [int]$resp.StatusCode
            IsSuccess  = [bool]$resp.IsSuccessStatusCode
            Body       = $body
        }
    }
    finally {
        if ($null -ne $resp) { $resp.Dispose() }
        if ($null -ne $req)  { $req.Dispose() }
        if ($null -ne $cts)  { $cts.Dispose() }
    }
}

function Get-IntelX {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Address,

        [string]$ApiKey = $env:INTELX_API_KEY,

        [string]$ScriptRoot = $PSScriptRoot,

        [hashtable]$Styles = @{ Cha = @{}; Pen = @{} }
    )

    $chaStyle          = $Styles.Cha
    $penStyle          = $Styles.Pen
    $hasExplicitApiKey = $PSBoundParameters.ContainsKey('ApiKey') -and -not [string]::IsNullOrWhiteSpace($ApiKey)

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

    if ([string]::IsNullOrWhiteSpace($srcRoot)) {
        return [PSCustomObject]@{
            Source   = 'IntelligenceX'
            Status   = 'Error'
            Count    = 0
            Findings = @()
            Error    = "The root directory 'src' was not found"
        }
    }

    $envRelLabel  = [System.IO.Path]::Combine('Support', '.env')
    $envFilePath  = [System.IO.Path]::Combine($srcRoot, 'Support', '.env')
    $setEnvScript = [System.IO.Path]::Combine($srcRoot, 'Runtime', 'SetEnv.ps1')
    if (Test-Path -LiteralPath $setEnvScript -PathType Leaf) { . $setEnvScript }

    $showIntelxGuide = {
        Write-Host "    How to obtain an Intelligence X API Key:" @chaStyle
        Write-Host "    1. Sign up or login at https://intelx.io" @chaStyle
        Write-Host "    2. Open the Account menu -> tab Developer / API (intelx.io/account?tab=developer)" @chaStyle
        Write-Host "    3. Copy your API Key`n" @chaStyle
    }

    if (-not $hasExplicitApiKey) {
        if ([string]::IsNullOrWhiteSpace($ApiKey) -and -not (Test-Path -LiteralPath $envFilePath -PathType Leaf)) {
            Write-Host "    [!] The .env support file has not been found." @penStyle
            if (Get-Command -Name 'setEnv' -ErrorAction SilentlyContinue) {
                & $showIntelxGuide
                $null = setEnv -KeyName 'INTELX_API_KEY' -EnvPath $envFilePath
            }
            $ApiKey = $env:INTELX_API_KEY
        }

        if (Test-Path -LiteralPath $envFilePath -PathType Leaf) {
            foreach ($line in [System.IO.File]::ReadLines($envFilePath, [System.Text.Encoding]::UTF8)) {
                $trimmedLine = $line.Trim()
                if ([string]::IsNullOrWhiteSpace($trimmedLine) -or $trimmedLine.StartsWith('#')) { continue }
                if ($trimmedLine -match '\A(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\z') {
                    $k = $Matches[1]
                    if ($k -ne 'INTELX_API_KEY') { continue }

                    $rawVal = $Matches[2].Trim()
                    $v = if ($rawVal -match '\A"(.*)"\s*(?:#.*)?\z') {
                        $Matches[1]
                    }
                    elseif ($rawVal -match "\A'(.*)'\s*(?:#.*)?\z") {
                        $Matches[1]
                    }
                    else {
                        ($rawVal -replace '\s+#.*\z', '').Trim()
                    }
                    [System.Environment]::SetEnvironmentVariable($k, $v, 'Process')
                }
            }

            if ([string]::IsNullOrWhiteSpace($env:INTELX_API_KEY)) {
                Write-Host "    `n[!] INTELX_API_KEY has not been set in $envRelLabel." @penStyle
                if (Get-Command -Name 'setEnv' -ErrorAction SilentlyContinue) {
                    & $showIntelxGuide
                    $null = setEnv -KeyName 'INTELX_API_KEY' -EnvPath $envFilePath
                }
            }

            $ApiKey = $env:INTELX_API_KEY
        }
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
    $headers = @{ 'x-key' = $ApiKey.Trim() }

    $searchBody = @{
        term       = $Address
        maxresults = 10
        media      = 0
        sort       = 2
        terminate  = @()
    } | ConvertTo-Json -Compress

    $authAttempt     = 0
    $maxAuthAttempts = 2

    while ($true) {
        try {
            $initRes = Invoke-GarudaEmailHttp -Uri "$baseUrl/intelligent/search" -Method 'POST' -Headers $headers -JsonBody $searchBody -TimeoutSec 10
            if (-not $initRes.IsSuccess) {
                $statusCode = $initRes.StatusCode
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

                $errMsg = switch ($statusCode) {
                    401     { 'Invalid API Key (401)' }
                    402     { 'Daily search credit exhausted (402)' }
                    403     { 'Access forbidden (403)' }
                    429     { 'Rate limit exceeded (429)' }
                    default { "HTTP $statusCode" }
                }

                return [PSCustomObject]@{
                    Source   = 'IntelligenceX'
                    Status   = 'Error'
                    Count    = 0
                    Findings = @()
                    Error    = $errMsg
                }
            }

            $initResponse = if (-not [string]::IsNullOrWhiteSpace($initRes.Body)) {
                $initRes.Body | ConvertFrom-Json -ErrorAction Stop
            }
            else {
                $null
            }

            if ($null -eq $initResponse -or -not ($initResponse -is [psobject]) -or -not $initResponse.PSObject.Properties['id'] -or [string]::IsNullOrWhiteSpace([string]$initResponse.id)) {
                return [PSCustomObject]@{
                    Source   = 'IntelligenceX'
                    Status   = 'Error'
                    Count    = 0
                    Findings = @()
                    Error    = 'Failed to initialize search ID'
                }
            }

            $encodedSearchId = [System.Uri]::EscapeDataString([string]$initResponse.id)
            $records         = @()

            for ($attempt = 1; $attempt -le 3; $attempt++) {
                Start-Sleep -Milliseconds 1200
                $pollRes = Invoke-GarudaEmailHttp -Uri "$baseUrl/intelligent/search/result?id=$encodedSearchId&limit=10" -Method 'GET' -Headers $headers -TimeoutSec 10
                if (-not $pollRes.IsSuccess) {
                    throw "Result polling failed (HTTP $($pollRes.StatusCode))"
                }

                $resultResponse = if (-not [string]::IsNullOrWhiteSpace($pollRes.Body)) {
                    $pollRes.Body | ConvertFrom-Json -ErrorAction Stop
                }
                else {
                    $null
                }

                if ($null -ne $resultResponse -and $resultResponse.records -and @($resultResponse.records).Count -gt 0) {
                    $records = @($resultResponse.records)
                    break
                }

                if ($null -ne $resultResponse -and ($resultResponse.status -eq 1 -or $resultResponse.status -eq 2)) {
                    break
                }
            }

            try {
                $null = Invoke-GarudaEmailHttp -Uri "$baseUrl/intelligent/search/terminate?id=$encodedSearchId" -Method 'GET' -Headers $headers -TimeoutSec 5
            }
            catch {
                Write-Debug "IntelX terminate failed: $($_.Exception.Message)"
            }

            return [PSCustomObject]@{
                Source   = 'IntelligenceX'
                Status   = if ($records.Count -gt 0) { 'Exposed' } else { 'Clean' }
                Count    = $records.Count
                Findings = $records
                Error    = $null
            }
        }
        catch {
            return [PSCustomObject]@{
                Source   = 'IntelligenceX'
                Status   = 'Error'
                Count    = 0
                Findings = @()
                Error    = $_.Exception.Message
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
        $res = Invoke-GarudaEmailHttp -Uri $uri -Method 'GET' -TimeoutSec 10
        if ($res.StatusCode -eq 404) {
            return [PSCustomObject]@{ Source = 'HudsonRock-Cavalier'; Status = 'Clean'; Count = 0; Findings = @(); Error = $null }
        }
        if ($res.StatusCode -eq 429) {
            return [PSCustomObject]@{ Source = 'HudsonRock-Cavalier'; Status = 'Error'; Count = 0; Findings = @(); Error = 'Rate limit exceeded (429)' }
        }
        if (-not $res.IsSuccess) {
            return [PSCustomObject]@{ Source = 'HudsonRock-Cavalier'; Status = 'Error'; Count = 0; Findings = @(); Error = "HTTP $($res.StatusCode)" }
        }
        if ([string]::IsNullOrWhiteSpace($res.Body)) {
            return [PSCustomObject]@{ Source = 'HudsonRock-Cavalier'; Status = 'Error'; Count = 0; Findings = @(); Error = 'Empty API response' }
        }

        $response = $res.Body | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $response -or -not ($response -is [psobject]) -or
            (-not $response.PSObject.Properties['stealers'] -and -not $response.PSObject.Properties['message'])) {
            return [PSCustomObject]@{ Source = 'HudsonRock-Cavalier'; Status = 'Error'; Count = 0; Findings = @(); Error = 'Unexpected API response format' }
        }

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
        $res = Invoke-GarudaEmailHttp -Uri $uri -Method 'GET' -TimeoutSec 10
        if ($res.StatusCode -eq 404) {
            return [PSCustomObject]@{ Source = 'XposedOrNot'; Status = 'Clean'; Count = 0; Findings = @(); Error = $null }
        }
        if ($res.StatusCode -eq 429) {
            return [PSCustomObject]@{ Source = 'XposedOrNot'; Status = 'Error'; Count = 0; Findings = @(); Error = 'Rate limit exceeded (429)' }
        }
        if (-not $res.IsSuccess) {
            return [PSCustomObject]@{ Source = 'XposedOrNot'; Status = 'Error'; Count = 0; Findings = @(); Error = "HTTP $($res.StatusCode)" }
        }
        if ([string]::IsNullOrWhiteSpace($res.Body)) {
            return [PSCustomObject]@{ Source = 'XposedOrNot'; Status = 'Error'; Count = 0; Findings = @(); Error = 'Empty API response' }
        }

        $response = $res.Body | ConvertFrom-Json -ErrorAction Stop
        if ($null -eq $response -or -not ($response -is [psobject])) {
            return [PSCustomObject]@{ Source = 'XposedOrNot'; Status = 'Error'; Count = 0; Findings = @(); Error = 'Unexpected API response format' }
        }

        if ($response.PSObject.Properties['Error']) {
            $apiErr = [string]$response.Error
            if ($apiErr -match 'Not found') {
                return [PSCustomObject]@{ Source = 'XposedOrNot'; Status = 'Clean'; Count = 0; Findings = @(); Error = $null }
            }
            return [PSCustomObject]@{ Source = 'XposedOrNot'; Status = 'Error'; Count = 0; Findings = @(); Error = $apiErr }
        }

        if (-not $response.PSObject.Properties['breaches']) {
            return [PSCustomObject]@{ Source = 'XposedOrNot'; Status = 'Error'; Count = 0; Findings = @(); Error = 'Unexpected API response format' }
        }

        $breaches = @()
        if ($null -ne $response.breaches) {
            $rawBreaches = @($response.breaches)
            if ($rawBreaches.Count -gt 0 -and $rawBreaches[0] -is [System.Array]) {
                $breaches = @($rawBreaches[0] | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
            }
            else {
                $breaches = @($rawBreaches | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
            }
        }

        return [PSCustomObject]@{
            Source   = 'XposedOrNot'
            Status   = if ($breaches.Count -gt 0) { 'Exposed' } else { 'Clean' }
            Count    = $breaches.Count
            Findings = $breaches
            Error    = $null
        }
    }
    catch {
        return [PSCustomObject]@{ Source = 'XposedOrNot'; Status = 'Error'; Count = 0; Findings = @(); Error = $_.Exception.Message }
    }
}
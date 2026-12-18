function Get-DisplayDomainFromUrl {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Url
    )

    $parsedUri = $null
    if ([System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$parsedUri)) {
        return (ConvertTo-UrlSanitizedText $parsedUri.Host)
    }
    return (ConvertTo-UrlSanitizedText $Url)
}

function Invoke-VirusTotalUrlLookup {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Url,

        [Parameter(Mandatory = $true)]
        [string]$UrlHash,

        [Parameter(Mandatory = $true)]
        [string]$ApiKey,

        [Parameter(Mandatory = $true)]
        [string]$CacheDir,

        [Parameter(Mandatory = $true)]
        [int]$CacheHours,

        [AllowNull()]
        [System.Net.Http.HttpClient]$HttpClient = $null
    )

    $cacheFile  = [System.IO.Path]::Combine($CacheDir, "${UrlHash}_vt.json")
    $parsedData = $null
    $fromCache  = $false

    if (Test-Path -LiteralPath $cacheFile -PathType Leaf) {
        $fileInfo = Get-Item -LiteralPath $cacheFile
        if ($fileInfo.Length -gt 0 -and $fileInfo.LastWriteTimeUtc -gt [DateTime]::UtcNow.AddHours(-$CacheHours)) {
            try {
                $cachedRaw = [System.IO.File]::ReadAllText($cacheFile, [System.Text.Encoding]::UTF8)
                $cachedObj = $cachedRaw | ConvertFrom-Json -ErrorAction Stop
                $candidate = $null

                if ($cachedObj -is [System.Management.Automation.PSCustomObject]) {
                    $dataProp = $cachedObj.PSObject.Properties['data']
                    if ($null -ne $dataProp -and $dataProp.Value -is [System.Management.Automation.PSCustomObject]) {
                        $candidate = $dataProp.Value
                    }
                    elseif ($null -ne $cachedObj.PSObject.Properties['attributes']) {
                        $candidate = $cachedObj
                    }
                }

                if ($null -ne $candidate) {
                    $attrProp = $candidate.PSObject.Properties['attributes']
                    if ($null -ne $attrProp -and $attrProp.Value -is [System.Management.Automation.PSCustomObject]) {
                        $statsProp = $attrProp.Value.PSObject.Properties['last_analysis_stats']
                        if ($null -ne $statsProp -and $statsProp.Value -is [System.Management.Automation.PSCustomObject]) {
                            $parsedData = $candidate
                            $fromCache  = $true
                        }
                    }
                }
            }
            catch {
                Write-Debug "VT URL cache invalid for ${UrlHash}: $($_.Exception.Message)"
            }
        }
    }

    if ($null -eq $parsedData) {
        $trimmedKey = $ApiKey.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmedKey) -or $trimmedKey -match '[\x00-\x1F\x7F]') {
            return [PSCustomObject]@{ Verdict = 'ERROR (INVALID_KEY)'; FromCache = $false; StopFallback = $true }
        }

        $urlBytes = [System.Text.Encoding]::UTF8.GetBytes($Url)
        $urlId    = [Convert]::ToBase64String($urlBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        $vtUri    = "https://www.virustotal.com/api/v3/urls/$urlId"

        $localHandler = $null
        $localClient  = $null
        $activeClient = $HttpClient
        $req          = $null
        $resp         = $null

        try {
            if ($null -eq $activeClient) {
                Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
                $localHandler = [System.Net.Http.HttpClientHandler]::new()
                $localHandler.AllowAutoRedirect = $false
                $localHandler.UseCookies        = $false

                $localClient = [System.Net.Http.HttpClient]::new($localHandler)
                $localClient.Timeout = [TimeSpan]::FromSeconds(15)
                $localClient.MaxResponseContentBufferSize = 2MB
                $activeClient = $localClient
            }

            $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $vtUri)
            if (-not $req.Headers.TryAddWithoutValidation('x-apikey', $trimmedKey)) {
                return [PSCustomObject]@{ Verdict = 'ERROR (INVALID_KEY)'; FromCache = $false; StopFallback = $true }
            }
            [void]$req.Headers.TryAddWithoutValidation('Accept', 'application/json')

            $resp       = $activeClient.SendAsync($req).GetAwaiter().GetResult()
            $statusCode = [int]$resp.StatusCode

            if ($statusCode -eq 404) {
                return [PSCustomObject]@{ Verdict = 'NOT_FOUND'; FromCache = $false; StopFallback = $false }
            }
            if ($statusCode -eq 429) {
                return [PSCustomObject]@{ Verdict = 'RATE_LIMITED'; FromCache = $false; StopFallback = $true }
            }
            if ($statusCode -eq 401) {
                return [PSCustomObject]@{ Verdict = 'ERROR (401)'; FromCache = $false; StopFallback = $true }
            }
            if (-not $resp.IsSuccessStatusCode) {
                return [PSCustomObject]@{ Verdict = "ERROR ($statusCode)"; FromCache = $false; StopFallback = $false }
            }

            $bodyText = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            $parsed   = if (-not [string]::IsNullOrWhiteSpace($bodyText)) {
                $bodyText | ConvertFrom-Json -ErrorAction Stop
            }
            else {
                $null
            }

            $validData = $null
            if ($parsed -is [System.Management.Automation.PSCustomObject]) {
                $dataProp = $parsed.PSObject.Properties['data']
                if ($null -ne $dataProp -and $dataProp.Value -is [System.Management.Automation.PSCustomObject]) {
                    $attrProp = $dataProp.Value.PSObject.Properties['attributes']
                    if ($null -ne $attrProp -and $attrProp.Value -is [System.Management.Automation.PSCustomObject]) {
                        $statsProp = $attrProp.Value.PSObject.Properties['last_analysis_stats']
                        if ($null -ne $statsProp -and $statsProp.Value -is [System.Management.Automation.PSCustomObject]) {
                            $validData = $dataProp.Value
                        }
                    }
                }
            }

            if ($null -eq $validData) {
                return [PSCustomObject]@{ Verdict = 'UNKNOWN'; FromCache = $false; StopFallback = $false }
            }

            $parsedData = $validData

            $tmpCache = "$cacheFile.$PID.tmp"
            try {
                [System.IO.File]::WriteAllText($tmpCache, $bodyText, [System.Text.UTF8Encoding]::new($false))
                if (Test-Path -LiteralPath $cacheFile -PathType Leaf) {
                    [System.IO.File]::Replace($tmpCache, $cacheFile, $null)
                }
                else {
                    [System.IO.File]::Move($tmpCache, $cacheFile)
                }
            }
            catch {
                if (Test-Path -LiteralPath $tmpCache) {
                    Remove-Item -LiteralPath $tmpCache -Force -ErrorAction SilentlyContinue
                }
                Write-Debug "VT URL cache write failed: $($_.Exception.Message)"
            }
        }
        catch {
            return [PSCustomObject]@{ Verdict = 'TIMEOUT/ERR'; FromCache = $false; StopFallback = $false }
        }
        finally {
            if ($null -ne $resp)         { $resp.Dispose() }
            if ($null -ne $req)          { $req.Dispose() }
            if ($null -ne $localClient)  { $localClient.Dispose() }
            if ($null -ne $localHandler) { $localHandler.Dispose() }
        }
    }

    $stats = $null
    if ($parsedData -is [System.Management.Automation.PSCustomObject]) {
        $attrProp = $parsedData.PSObject.Properties['attributes']
        if ($null -ne $attrProp -and $attrProp.Value -is [System.Management.Automation.PSCustomObject]) {
            $statsProp = $attrProp.Value.PSObject.Properties['last_analysis_stats']
            if ($null -ne $statsProp -and $statsProp.Value -is [System.Management.Automation.PSCustomObject]) {
                $stats = $statsProp.Value
            }
        }
    }

    if ($null -eq $stats) {
        return [PSCustomObject]@{ Verdict = 'UNKNOWN'; FromCache = $fromCache; StopFallback = $false }
    }

    $malProp    = $stats.PSObject.Properties['malicious']
    $susProp    = $stats.PSObject.Properties['suspicious']
    $malicious  = if ($null -ne $malProp -and $null -ne $malProp.Value) { [int]$malProp.Value } else { 0 }
    $suspicious = if ($null -ne $susProp -and $null -ne $susProp.Value) { [int]$susProp.Value } else { 0 }
    $verdict    = if ($malicious -gt 0) { 'MALICIOUS' }
                  elseif ($suspicious -gt 0) { 'SUSPICIOUS' }
                  else { 'SAFE' }

    return [PSCustomObject]@{
        Verdict      = $verdict
        FromCache    = $fromCache
        StopFallback = $false
    }
}

function Invoke-UrlScanVerification {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [string[]]$Urls,

        [Parameter(Mandatory = $true)]
        [hashtable]$Config,

        [Parameter(Mandatory = $true)]
        [hashtable]$Styles,

        [ValidateRange(1, 168)]
        [int]$CacheHours = 12
    )

    if ($Urls.Count -eq 0) { return }

    Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue

    $chaStyle     = $Styles.Cha
    $penStyle     = $Styles.Pen
    $apiKey       = if ($Config.ContainsKey('ApiKey'))       { [string]$Config.ApiKey }       else { '' }
    $envFilePath  = if ($Config.ContainsKey('EnvFilePath'))  { [string]$Config.EnvFilePath }  else { $null }
    $setEnvScript = if ($Config.ContainsKey('SetEnvScript')) { [string]$Config.SetEnvScript } else { $null }
    $cfgVtKey     = if ($Config.ContainsKey('VtApiKey'))     { [string]$Config.VtApiKey }     else { '' }
    $envRelLabel  = [System.IO.Path]::Combine('Support', '.env')

    $localAppData = [Environment]::GetFolderPath('LocalApplicationData')
    $cacheRoot = if (-not [string]::IsNullOrWhiteSpace($localAppData)) {
        [System.IO.Path]::Combine($localAppData, 'Garuda')
    }
    else {
        $rawUser = if (-not [string]::IsNullOrWhiteSpace($env:USER)) {
            $env:USER
        }
        elseif (-not [string]::IsNullOrWhiteSpace($env:USERNAME)) {
            $env:USERNAME
        }
        else {
            'default'
        }
        $userTag = $rawUser -replace '[^a-zA-Z0-9_-]', '_'
        [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), "garuda_url_cache_$userTag")
    }

    $cacheDir = [System.IO.Path]::Combine($cacheRoot, 'urlscans_cache')
    if (-not (Test-Path -LiteralPath $cacheDir -PathType Container)) {
        New-Item -Path $cacheDir -ItemType Directory -Force | Out-Null
    }

    $vtCacheDir = [System.IO.Path]::Combine($cacheRoot, 'vt_url_cache')
    if (-not (Test-Path -LiteralPath $vtCacheDir -PathType Container)) {
        New-Item -Path $vtCacheDir -ItemType Directory -Force | Out-Null
    }

    $vtApiKey      = if (-not [string]::IsNullOrWhiteSpace($cfgVtKey)) { $cfgVtKey } else { $env:VT_API_KEY }
    $useVtFallback = $false

    if (-not (Get-Command -Name 'setEnv' -ErrorAction SilentlyContinue)) {
        if ([string]::IsNullOrWhiteSpace($setEnvScript) -and -not [string]::IsNullOrWhiteSpace($envFilePath)) {
            $srcRoot = Split-Path -Parent (Split-Path -Parent $envFilePath)
            if (-not [string]::IsNullOrWhiteSpace($srcRoot)) {
                $setEnvScript = [System.IO.Path]::Combine($srcRoot, 'Runtime', 'SetEnv.ps1')
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($setEnvScript) -and (Test-Path -LiteralPath $setEnvScript -PathType Leaf)) {
            . $setEnvScript
        }
    }
    $hasSetEnv = (-not [string]::IsNullOrWhiteSpace($envFilePath)) -and ($null -ne (Get-Command -Name 'setEnv' -ErrorAction SilentlyContinue))

    $getUrlScansVerdict = {
        param([AllowNull()][object]$Obj)
        if (-not ($Obj -is [System.Management.Automation.PSCustomObject])) { return $null }
        $vProp = $Obj.PSObject.Properties['verdict']
        if ($null -eq $vProp -or $null -eq $vProp.Value) { return $null }
        if ($vProp.Value -is [string]) {
            if (-not [string]::IsNullOrWhiteSpace($vProp.Value)) { return $vProp.Value }
            return $null
        }
        if ($vProp.Value -is [System.Management.Automation.PSCustomObject]) {
            $innerProp = $vProp.Value.PSObject.Properties['verdict']
            if ($null -ne $innerProp -and -not [string]::IsNullOrWhiteSpace([string]$innerProp.Value)) {
                return [string]$innerProp.Value
            }
        }
        return $null
    }

    $writeAtomicCache = {
        param([string]$TargetPath, [string]$Content)
        $tmpCache = "$TargetPath.$PID.tmp"
        try {
            [System.IO.File]::WriteAllText($tmpCache, $Content, [System.Text.UTF8Encoding]::new($false))
            if (Test-Path -LiteralPath $TargetPath -PathType Leaf) {
                [System.IO.File]::Replace($tmpCache, $TargetPath, $null)
            }
            else {
                [System.IO.File]::Move($tmpCache, $TargetPath)
            }
        }
        catch {
            if (Test-Path -LiteralPath $tmpCache) {
                Remove-Item -LiteralPath $tmpCache -Force -ErrorAction SilentlyContinue
            }
            Write-Debug "URLScans cache write failed: $($_.Exception.Message)"
        }
    }

    $scanHandler    = $null
    $scanClient     = $null
    $vtHandler      = $null
    $vtClient       = $null
    $sha256         = $null
    $scanResults    = [System.Collections.Generic.List[PSCustomObject]]::new()
    $authAttempt    = 0
    $maxAuthRetry   = 2
    $vtAuthAttempt  = 0
    $maxVtAuthRetry = 2

    Write-Host "[*] Checking $($Urls.Count) Unique URLs on URLScans.com (Cache: ${CacheHours}h)..." @chaStyle

    try {
        $scanHandler = [System.Net.Http.HttpClientHandler]::new()
        $scanHandler.UseCookies = $false
        $scanClient = [System.Net.Http.HttpClient]::new($scanHandler)
        $scanClient.Timeout = [TimeSpan]::FromSeconds(45)
        $scanClient.MaxResponseContentBufferSize = 2MB

        $sha256    = [System.Security.Cryptography.SHA256]::Create()
        $totalUrls = $Urls.Count
        $idx       = 0

        foreach ($rawUrl in $Urls) {
            $idx++
            $fullUrl       = ConvertTo-UrlSanitizedText $rawUrl
            $displayDomain = Get-DisplayDomainFromUrl -Url $fullUrl
            $stopQueue     = $false

            $hashBytes = $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($fullUrl.ToLowerInvariant()))
            $urlHash   = [System.BitConverter]::ToString($hashBytes).Replace('-', '').ToLowerInvariant()
            $cacheFile = [System.IO.Path]::Combine($cacheDir, "$urlHash.json")

            if (Test-Path -LiteralPath $cacheFile -PathType Leaf) {
                $fileInfo = Get-Item -LiteralPath $cacheFile
                if ($fileInfo.Length -gt 0 -and $fileInfo.LastWriteTimeUtc -gt [DateTime]::UtcNow.AddHours(-$CacheHours)) {
                    try {
                        $cachedRaw  = [System.IO.File]::ReadAllText($cacheFile, [System.Text.Encoding]::UTF8)
                        $cachedObj  = $cachedRaw | ConvertFrom-Json -ErrorAction Stop
                        $verdictVal = & $getUrlScansVerdict $cachedObj

                        if (-not [string]::IsNullOrWhiteSpace($verdictVal)) {
                            $cleanVerdict = (ConvertTo-UrlSanitizedText $verdictVal).ToUpperInvariant()
                            Write-Host "    [$idx/$totalUrls] [CACHE] $displayDomain -> $cleanVerdict" @chaStyle

                            $scanResults.Add([PSCustomObject]@{
                                DetectedUrl = $displayDomain
                                Verdict     = $cleanVerdict
                                Source      = 'URLScans'
                                FullUrl     = $fullUrl
                            })
                            continue
                        }
                    }
                    catch {
                        Write-Debug "URLScans cache invalid for ${urlHash}: $($_.Exception.Message)"
                    }
                }
            }

            if (-not $useVtFallback) {
                Write-Host "    [$idx/$totalUrls] [SCAN]  $displayDomain" @chaStyle

                while ($true) {
                    $req  = $null
                    $resp = $null
                    try {
                        $trimmedKey = $apiKey.Trim()
                        if ([string]::IsNullOrWhiteSpace($trimmedKey) -or $trimmedKey -match '[\x00-\x1F\x7F]') {
                            Write-Host "[!] URLScans API key is empty or contains invalid characters." @penStyle
                            $stopQueue = $true
                            break
                        }

                        $endpointUri = "https://urlscans.com/api/scan?url=$([System.Uri]::EscapeDataString($fullUrl))"
                        $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $endpointUri)
                        if (-not $req.Headers.TryAddWithoutValidation('X-API-Key', $trimmedKey)) {
                            Write-Host "[!] Failed to set URLScans API key request header." @penStyle
                            $stopQueue = $true
                            break
                        }
                        [void]$req.Headers.TryAddWithoutValidation('Accept', 'application/json')

                        $resp       = $scanClient.SendAsync($req).GetAwaiter().GetResult()
                        $statusCode = [int]$resp.StatusCode
                        $bodyText   = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()

                        if ($resp.IsSuccessStatusCode) {
                            $parsed = if (-not [string]::IsNullOrWhiteSpace($bodyText)) {
                                $bodyText | ConvertFrom-Json -ErrorAction Stop
                            }
                            else {
                                $null
                            }

                            $verdictVal = & $getUrlScansVerdict $parsed
                            if (-not [string]::IsNullOrWhiteSpace($verdictVal)) {
                                & $writeAtomicCache $cacheFile $bodyText
                                $cleanVerdict = (ConvertTo-UrlSanitizedText $verdictVal).ToUpperInvariant()
                            }
                            else {
                                $cleanVerdict = 'UNKNOWN'
                            }

                            $scanResults.Add([PSCustomObject]@{
                                DetectedUrl = $displayDomain
                                Verdict     = $cleanVerdict
                                Source      = 'URLScans'
                                FullUrl     = $fullUrl
                            })
                            break
                        }
                        elseif ($statusCode -eq 401 -and $authAttempt -lt $maxAuthRetry) {
                            $authAttempt++
                            Write-Host "[!] The URLScans API key is invalid (HTTP 401)." @penStyle
                            if ($hasSetEnv) {
                                Show-UrlScansGuide -ChaStyle $chaStyle
                                $isUpdated = setEnv -KeyName 'URLSCANS_API_KEY' -EnvPath $envFilePath
                                if ($isUpdated -and -not [string]::IsNullOrWhiteSpace($env:URLSCANS_API_KEY)) {
                                    $apiKey = $env:URLSCANS_API_KEY
                                    continue
                                }
                            }
                            $stopQueue = $true
                            break
                        }
                        elseif ($statusCode -eq 429) {
                            Write-Host "[!] URLScans rate limited (HTTP 429). Switching to VirusTotal..." @penStyle
                            $useVtFallback = $true
                            break
                        }
                        else {
                            $scanResults.Add([PSCustomObject]@{
                                DetectedUrl = $displayDomain
                                Verdict     = "ERROR ($statusCode)"
                                Source      = 'URLScans'
                                FullUrl     = $fullUrl
                            })
                            break
                        }
                    }
                    catch {
                        $scanResults.Add([PSCustomObject]@{
                            DetectedUrl = $displayDomain
                            Verdict     = "TIMEOUT/ERR"
                            Source      = 'URLScans'
                            FullUrl     = $fullUrl
                        })
                        break
                    }
                    finally {
                        if ($null -ne $resp) { $resp.Dispose() }
                        if ($null -ne $req)  { $req.Dispose() }
                    }
                }
            }

            if ($useVtFallback) {
                if ([string]::IsNullOrWhiteSpace($vtApiKey)) {
                    Write-Host "[!] VT_API_KEY has not been set in $envRelLabel." @penStyle
                    if ($hasSetEnv) {
                        Show-VirusTotalGuide -ChaStyle $chaStyle
                        $null = setEnv -KeyName 'VT_API_KEY' -EnvPath $envFilePath
                        $vtApiKey = $env:VT_API_KEY
                    }

                    if ([string]::IsNullOrWhiteSpace($vtApiKey)) {
                        Write-Host "[!] VT_API_KEY is still empty. Stopping the queue." @penStyle
                        $scanResults.Add([PSCustomObject]@{
                            DetectedUrl = $displayDomain
                            Verdict     = "RATE_LIMITED"
                            Source      = 'URLScans'
                            FullUrl     = $fullUrl
                        })
                        $stopQueue = $true
                    }
                }

                if (-not $stopQueue) {
                    if ($null -eq $vtClient) {
                        $vtHandler = [System.Net.Http.HttpClientHandler]::new()
                        $vtHandler.AllowAutoRedirect = $false
                        $vtHandler.UseCookies        = $false

                        $vtClient = [System.Net.Http.HttpClient]::new($vtHandler)
                        $vtClient.Timeout = [TimeSpan]::FromSeconds(15)
                        $vtClient.MaxResponseContentBufferSize = 2MB
                    }

                    while ($true) {
                        $vtParams = @{
                            Url        = $fullUrl
                            UrlHash    = $urlHash
                            ApiKey     = $vtApiKey
                            CacheDir   = $vtCacheDir
                            CacheHours = $CacheHours
                            HttpClient = $vtClient
                        }
                        $vtRes = Invoke-VirusTotalUrlLookup @vtParams

                        if ($vtRes.Verdict -eq 'ERROR (401)' -and $vtAuthAttempt -lt $maxVtAuthRetry) {
                            $vtAuthAttempt++
                            Write-Host "[!] The VirusTotal API key is invalid (HTTP 401)." @penStyle
                            if ($hasSetEnv) {
                                Show-VirusTotalGuide -ChaStyle $chaStyle
                                $isUpdated = setEnv -KeyName 'VT_API_KEY' -EnvPath $envFilePath
                                if ($isUpdated -and -not [string]::IsNullOrWhiteSpace($env:VT_API_KEY)) {
                                    $vtApiKey = $env:VT_API_KEY
                                    continue
                                }
                            }
                            $scanResults.Add([PSCustomObject]@{
                                DetectedUrl = $displayDomain
                                Verdict     = $vtRes.Verdict
                                Source      = 'VirusTotal'
                                FullUrl     = $fullUrl
                            })
                            $stopQueue = $true
                            break
                        }

                        $vtTag = if ($vtRes.FromCache) { '[VT-CACHE]' } else { '[VT]      ' }
                        Write-Host "    [$idx/$totalUrls] $vtTag $displayDomain -> $($vtRes.Verdict)" @chaStyle

                        $scanResults.Add([PSCustomObject]@{
                            DetectedUrl = $displayDomain
                            Verdict     = $vtRes.Verdict
                            Source      = 'VirusTotal'
                            FullUrl     = $fullUrl
                        })

                        if ($vtRes.StopFallback) {
                            $stopReason = if ($vtRes.Verdict -eq 'RATE_LIMITED') { 'VirusTotal also hit rate limit (HTTP 429).' } else { "VirusTotal auth error ($($vtRes.Verdict))." }
                            Write-Host "[!] $stopReason Stopping the queue." @penStyle
                            $stopQueue = $true
                        }
                        break
                    }
                }
            }

            if ($stopQueue) { break }
            Start-Sleep -Milliseconds 250
        }
    }
    finally {
        if ($null -ne $sha256)      { $sha256.Dispose() }
        if ($null -ne $vtClient)    { $vtClient.Dispose() }
        if ($null -ne $vtHandler)   { $vtHandler.Dispose() }
        if ($null -ne $scanClient)  { $scanClient.Dispose() }
        if ($null -ne $scanHandler) { $scanHandler.Dispose() }
    }

    if ($scanResults.Count -gt 0) {
        $maliciousCount  = @($scanResults | Where-Object { $_.Verdict -eq 'MALICIOUS' }).Count
        $suspiciousCount = @($scanResults | Where-Object { $_.Verdict -eq 'SUSPICIOUS' }).Count
        $safeCount       = @($scanResults | Where-Object { $_.Verdict -eq 'SAFE' }).Count
        $threatItems     = @($scanResults | Where-Object { $_.Verdict -in 'MALICIOUS', 'SUSPICIOUS' })
        $unverifiedItems = @($scanResults | Where-Object { $_.Verdict -notin 'MALICIOUS', 'SUSPICIOUS', 'SAFE' })
        $summaryStyle    = if ($threatItems.Count -gt 0) { $penStyle } else { $chaStyle }

        Write-Host "`n[+] Total Unique Network URLs Detected: $($scanResults.Count) (Malicious: $maliciousCount | Suspicious: $suspiciousCount | Safe: $safeCount | Unverified: $($unverifiedItems.Count))" @summaryStyle
        $scanResults | Format-Table -Property DetectedUrl, Verdict, Source -AutoSize | Out-Host

        if ($threatItems.Count -gt 0) {
            Write-Host "[!] Detail URL Berisiko ($($threatItems.Count)):" @penStyle
            foreach ($t in $threatItems) {
                Write-Host "    [$($t.Verdict)] ($($t.Source)) $($t.FullUrl)" @penStyle
            }
        }

        if ($unverifiedItems.Count -gt 0) {
            Write-Host "[?] Belum Terverifikasi / Gagal Scan ($($unverifiedItems.Count)):" @chaStyle
            foreach ($u in $unverifiedItems) {
                Write-Host "    [$($u.Verdict)] ($($u.Source)) $($u.FullUrl)" @chaStyle
            }
        }
    }
}
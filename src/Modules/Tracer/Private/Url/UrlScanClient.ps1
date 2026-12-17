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
        [int]$CacheHours
    )

    $cacheFile  = Join-Path $CacheDir "$($UrlHash)_vt.json"
    $parsedData = $null
    $fromCache  = $false

    if (Test-Path $cacheFile) {
        $fileInfo = Get-Item $cacheFile
        if ($fileInfo.LastWriteTime -gt (Get-Date).AddHours(-$CacheHours)) {
            try {
                $cachedObj  = (Get-Content -Path $cacheFile -Raw -ErrorAction Stop) | ConvertFrom-Json -ErrorAction Stop
                $parsedData = if ($cachedObj.data) { $cachedObj.data } else { $cachedObj }
                $fromCache  = $true
            }
            catch {}
        }
    }

    if ($null -eq $parsedData) {
        $urlBytes = [System.Text.Encoding]::UTF8.GetBytes($Url)
        $urlId    = [Convert]::ToBase64String($urlBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        $vtUri    = "https://www.virustotal.com/api/v3/urls/$urlId"

        $handler = [System.Net.Http.HttpClientHandler]::new()
        $handler.AllowAutoRedirect = $false
        $handler.UseCookies        = $false

        $client = [System.Net.Http.HttpClient]::new($handler)
        $client.Timeout = [TimeSpan]::FromSeconds(15)
        $client.MaxResponseContentBufferSize = 2MB

        $req  = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $vtUri)
        $req.Headers.Add("x-apikey", $ApiKey.Trim())
        $req.Headers.Add("Accept", "application/json")
        $resp = $null

        try {
            $resp       = $client.SendAsync($req).GetAwaiter().GetResult()
            $statusCode = [int]$resp.StatusCode
            $bodyText   = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()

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

            $parsed     = $bodyText | ConvertFrom-Json -ErrorAction Stop
            $parsedData = $parsed.data
            try {
                [System.IO.File]::WriteAllText($cacheFile, $bodyText, [System.Text.UTF8Encoding]::new($false))
            } catch {}
        }
        catch {
            return [PSCustomObject]@{ Verdict = 'TIMEOUT/ERR'; FromCache = $false; StopFallback = $false }
        }
        finally {
            if ($null -ne $resp) { $resp.Dispose() }
            $req.Dispose()
            $client.Dispose()
            $handler.Dispose()
        }
    }

    $stats = $parsedData.attributes.last_analysis_stats
    if ($null -eq $stats) {
        return [PSCustomObject]@{ Verdict = 'UNKNOWN'; FromCache = $fromCache; StopFallback = $false }
    }

    $malicious  = if ($stats.malicious)  { [int]$stats.malicious }  else { 0 }
    $suspicious = if ($stats.suspicious) { [int]$stats.suspicious } else { 0 }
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

    $chaStyle = $Styles.Cha
    $penStyle = $Styles.Pen
    $apiKey   = $Config.ApiKey

    $cacheDir = Join-Path ([System.IO.Path]::GetTempPath()) "garuda_urlscans_cache"
    if (-not (Test-Path $cacheDir)) {
        New-Item -Path $cacheDir -ItemType Directory -Force | Out-Null
    }

    $vtCacheDir = Join-Path ([System.IO.Path]::GetTempPath()) "garuda_vt_url_cache"
    if (-not (Test-Path $vtCacheDir)) {
        New-Item -Path $vtCacheDir -ItemType Directory -Force | Out-Null
    }
    $vtApiKey      = if (-not [string]::IsNullOrWhiteSpace($Config.VtApiKey)) { $Config.VtApiKey } else { $env:VT_API_KEY }
    $useVtFallback = $false

    if (-not (Get-Command -Name 'setEnv' -ErrorAction SilentlyContinue)) {
        $srcRoot    = if ($Config.EnvFilePath) { Split-Path -Parent (Split-Path -Parent $Config.EnvFilePath) } else { $null }
        $setEnvPath = if ($srcRoot) { [System.IO.Path]::Combine($srcRoot, 'Runtime', 'SetEnv.ps1') } else { $null }
        if ($setEnvPath -and (Test-Path $setEnvPath)) {
            . $setEnvPath
        }
    }

    $scanHandler = [System.Net.Http.HttpClientHandler]::new()
    $scanHandler.UseCookies = $false
    $scanClient = [System.Net.Http.HttpClient]::new($scanHandler)
    $scanClient.Timeout = [TimeSpan]::FromSeconds(45)
    $scanClient.MaxResponseContentBufferSize = 2MB

    $sha256         = [System.Security.Cryptography.SHA256]::Create()
    $scanResults    = [System.Collections.Generic.List[PSCustomObject]]::new()
    $authAttempt    = 0
    $maxAuthRetry   = 2
    $vtAuthAttempt  = 0
    $maxVtAuthRetry = 2

    Write-Host "[*] Checking $($Urls.Count) Unique URLs on URLScans.com (Cache: ${CacheHours}h)..." @chaStyle

    try {
        $totalUrls = $Urls.Count
        $idx       = 0

        foreach ($rawUrl in $Urls) {
            $idx++
            $fullUrl       = ConvertTo-UrlSanitizedText $rawUrl
            $displayDomain = Get-DisplayDomainFromUrl -Url $fullUrl
            $stopQueue     = $false

            $hashBytes = $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($fullUrl.ToLowerInvariant()))
            $urlHash   = [System.BitConverter]::ToString($hashBytes).Replace('-', '').ToLowerInvariant()
            $cacheFile = Join-Path $cacheDir "$urlHash.json"

            if (Test-Path $cacheFile) {
                $fileInfo = Get-Item $cacheFile
                if ($fileInfo.LastWriteTime -gt (Get-Date).AddHours(-$CacheHours)) {
                    try {
                        $cachedObj    = (Get-Content -Path $cacheFile -Raw -ErrorAction Stop) | ConvertFrom-Json -ErrorAction Stop
                        $verdictVal   = if ($cachedObj.verdict -is [string]) { $cachedObj.verdict } elseif ($cachedObj.verdict.verdict) { [string]$cachedObj.verdict.verdict } else { "UNKNOWN" }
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
                    catch {
                        # Cache corrupted, proceed with query to API
                    }
                }
            }

            if (-not $useVtFallback) {
                Write-Host "    [$idx/$totalUrls] [SCAN]  $displayDomain" @chaStyle

                while ($true) {
                    $endpointUri = "https://urlscans.com/api/scan?url=$([System.Uri]::EscapeDataString($fullUrl))"
                    $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $endpointUri)
                    $req.Headers.Add("X-API-Key", $apiKey.Trim())
                    $req.Headers.Add("Accept", "application/json")

                    try {
                        $resp = $scanClient.SendAsync($req).GetAwaiter().GetResult()
                        try {
                            $statusCode = [int]$resp.StatusCode
                            $bodyText   = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()

                            if ($resp.IsSuccessStatusCode) {
                                $parsed = $bodyText | ConvertFrom-Json -ErrorAction Stop
                                try {
                                    [System.IO.File]::WriteAllText($cacheFile, $bodyText, [System.Text.UTF8Encoding]::new($false))
                                } catch {}

                                $verdictVal = if ($parsed.verdict -is [string]) { $parsed.verdict } elseif ($parsed.verdict.verdict) { [string]$parsed.verdict.verdict } else { "UNKNOWN" }

                                $scanResults.Add([PSCustomObject]@{
                                    DetectedUrl = $displayDomain
                                    Verdict     = (ConvertTo-UrlSanitizedText $verdictVal).ToUpperInvariant()
                                    Source      = 'URLScans'
                                    FullUrl     = $fullUrl
                                })
                                break
                            }
                            elseif ($statusCode -eq 401 -and $authAttempt -lt $maxAuthRetry) {
                                $authAttempt++
                                Write-Host "[!] The URLScans API key is invalid (HTTP 401)." @penStyle
                                Show-UrlScansGuide -ChaStyle $chaStyle
                                $isUpdated = setEnv -KeyName 'URLSCANS_API_KEY' -EnvPath $Config.EnvFilePath
                                if ($isUpdated -and -not [string]::IsNullOrWhiteSpace($env:URLSCANS_API_KEY)) {
                                    $apiKey = $env:URLSCANS_API_KEY
                                    continue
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
                        finally {
                            $resp.Dispose()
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
                        $req.Dispose()
                    }
                }
            }

            if ($useVtFallback) {
                if ([string]::IsNullOrWhiteSpace($vtApiKey)) {
                    Write-Host "[!] VT_API_KEY has not been set in Support\.env." @penStyle
                    Show-VirusTotalGuide -ChaStyle $chaStyle
                    $null = setEnv -KeyName 'VT_API_KEY' -EnvPath $Config.EnvFilePath
                    $vtApiKey = $env:VT_API_KEY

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
                    while ($true) {
                        $vtRes = Invoke-VirusTotalUrlLookup -Url $fullUrl -UrlHash $urlHash -ApiKey $vtApiKey -CacheDir $vtCacheDir -CacheHours $CacheHours

                        if ($vtRes.Verdict -eq 'ERROR (401)' -and $vtAuthAttempt -lt $maxVtAuthRetry) {
                            $vtAuthAttempt++
                            Write-Host "[!] The VirusTotal API key is invalid (HTTP 401)." @penStyle
                            Show-VirusTotalGuide -ChaStyle $chaStyle
                            $isUpdated = setEnv -KeyName 'VT_API_KEY' -EnvPath $Config.EnvFilePath
                            if ($isUpdated -and -not [string]::IsNullOrWhiteSpace($env:VT_API_KEY)) {
                                $vtApiKey = $env:VT_API_KEY
                                continue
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
        $sha256.Dispose()
        $scanClient.Dispose()
        $scanHandler.Dispose()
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
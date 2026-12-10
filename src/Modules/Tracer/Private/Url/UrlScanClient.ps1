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

    # Client khusus URLScans dengan timeout 45 detik agar live scan tidak terputus
    $scanHandler = [System.Net.Http.HttpClientHandler]::new()
    $scanHandler.UseCookies = $false
    $scanClient = [System.Net.Http.HttpClient]::new($scanHandler)
    $scanClient.Timeout = [TimeSpan]::FromSeconds(45)
    $scanClient.MaxResponseContentBufferSize = 2MB

    $sha256       = [System.Security.Cryptography.SHA256]::Create()
    $scanResults  = [System.Collections.Generic.List[PSCustomObject]]::new()
    $authAttempt  = 0
    $maxAuthRetry = 2

    Write-Host "[*] Checking $($Urls.Count) Unique URLs on URLScans.com (Cache: ${CacheHours}h)..." @chaStyle

    try {
        $totalUrls = $Urls.Count
        $idx       = 0

        foreach ($rawUrl in $Urls) {
            $idx++
            # URL lengkap tetap dipakai untuk cache key, parameter API ?url=, dan detail akhir
            $fullUrl       = ConvertTo-UrlSanitizedText $rawUrl
            $displayDomain = Get-DisplayDomainFromUrl -Url $fullUrl

            $hashBytes = $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($fullUrl.ToLowerInvariant()))
            $urlHash   = [System.BitConverter]::ToString($hashBytes).Replace('-', '').ToLowerInvariant()
            $cacheFile = Join-Path $cacheDir "$urlHash.json"

            # 1. Cek cache lokal terlebih dahulu
            if (Test-Path $cacheFile) {
                $fileInfo = Get-Item $cacheFile
                if ($fileInfo.LastWriteTime -gt (Get-Date).AddHours(-$CacheHours)) {
                    try {
                        $cachedObj = (Get-Content -Path $cacheFile -Raw -ErrorAction Stop) | ConvertFrom-Json -ErrorAction Stop
                        $verdictVal = if ($cachedObj.verdict -is [string]) { $cachedObj.verdict } elseif ($cachedObj.verdict.verdict) { [string]$cachedObj.verdict.verdict } else { "UNKNOWN" }
                        $cleanVerdict = (ConvertTo-UrlSanitizedText $verdictVal).ToUpperInvariant()

                        Write-Host "    [$idx/$totalUrls] [CACHE] $displayDomain -> $cleanVerdict" @chaStyle

                        $scanResults.Add([PSCustomObject]@{
                            DetectedUrl = $displayDomain
                            Verdict     = $cleanVerdict
                            FullUrl     = $fullUrl
                        })
                        continue
                    }
                    catch {
                        # Cache rusak, lanjutkan query ke API
                    }
                }
            }

            Write-Host "    [$idx/$totalUrls] [SCAN]  $displayDomain" @chaStyle

            # 2. Kirim URL lengkap ke GET https://urlscans.com/api/scan?url=...
            $stopQueue = $false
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
                                FullUrl     = $fullUrl
                            })
                            break
                        }
                        elseif ($statusCode -eq 401 -and $authAttempt -lt $maxAuthRetry) {
                            $authAttempt++
                            Write-Host "[!] API Key URLScans tidak valid (HTTP 401)." @penStyle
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
                            Write-Host "[!] Rate limit atau kuota URLScans tercapai (HTTP 429). Menghentikan antrean." @penStyle
                            $scanResults.Add([PSCustomObject]@{
                                DetectedUrl = $displayDomain
                                Verdict     = "RATE_LIMITED"
                                FullUrl     = $fullUrl
                            })
                            $stopQueue = $true
                            break
                        }
                        else {
                            $scanResults.Add([PSCustomObject]@{
                                DetectedUrl = $displayDomain
                                Verdict     = "ERROR ($statusCode)"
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
                        FullUrl     = $fullUrl
                    })
                    break
                }
                finally {
                    $req.Dispose()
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
        $summaryStyle    = if ($maliciousCount -gt 0 -or $suspiciousCount -gt 0) { $penStyle } else { $chaStyle }

        Write-Host "`n[+] Total Unique Network URLs Detected: $($scanResults.Count) (Malicious: $maliciousCount | Suspicious: $suspiciousCount | Safe: $safeCount)" @summaryStyle
        $scanResults | Format-Table -Property DetectedUrl, Verdict -AutoSize | Out-Host

        # Tampilkan detail URL lengkap di akhir khusus untuk verdict selain SAFE
        $nonSafeItems = @($scanResults | Where-Object { $_.Verdict -ne 'SAFE' })
        if ($nonSafeItems.Count -gt 0) {
            Write-Host "[!] Detail URL Non-Safe ($($nonSafeItems.Count)):" @penStyle
            foreach ($ns in $nonSafeItems) {
                Write-Host "    [$($ns.Verdict)] $($ns.FullUrl)" @penStyle
            }
        }
    }
}
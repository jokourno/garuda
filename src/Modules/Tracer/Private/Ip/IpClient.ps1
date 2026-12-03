function Get-AbuseIpReportData {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Ip,

        [Parameter(Mandatory = $true)]
        [int]$MaxAgeInDays,

        [Parameter(Mandatory = $true)]
        [int]$CacheHours,

        [Parameter(Mandatory = $true)]
        [hashtable]$Config,

        [Parameter(Mandatory = $true)]
        [hashtable]$Styles
    )

    Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue

    $chaStyle = $Styles.Cha
    $penStyle = $Styles.Pen
    $apiKey   = $Config.ApiKey

    # Cek cache lokal
    $cacheDir = Join-Path ([System.IO.Path]::GetTempPath()) "garuda_abuseipdb_cache"
    if (-not (Test-Path $cacheDir)) {
        New-Item -Path $cacheDir -ItemType Directory -Force | Out-Null
    }
    $safeFileKey = ($Ip -replace '[^a-zA-Z0-9._-]', '_') + "_${MaxAgeInDays}d.json"
    $cacheFile   = Join-Path $cacheDir $safeFileKey

    if (Test-Path $cacheFile) {
        $fileInfo = Get-Item $cacheFile
        if ($fileInfo.LastWriteTime -gt (Get-Date).AddHours(-$CacheHours)) {
            try {
                $cachedRaw = Get-Content -Path $cacheFile -Raw -ErrorAction Stop
                $cachedObj = $cachedRaw | ConvertFrom-Json -ErrorAction Stop
                $data      = if ($cachedObj.data) { $cachedObj.data } else { $cachedObj }
                return @{
                    Data        = $data
                    CacheStatus = "HIT ($CacheHours h)"
                }
            }
            catch {
                # Cache rusak, lanjutkan ke API
            }
        }
    }

    # Query API AbuseIPDB
    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.UseCookies = $false
    $client = [System.Net.Http.HttpClient]::new($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(10)
    $client.MaxResponseContentBufferSize = 1MB

    $authAttempt = 0
    $maxAuthAttempts = 2

    try {
        while ($true) {
            $uriStr = "https://api.abuseipdb.com/api/v2/check?ipAddress=$([System.Uri]::EscapeDataString($Ip))&maxAgeInDays=$MaxAgeInDays&verbose=true"
            $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $uriStr)
            $req.Headers.Add("Key", $apiKey.Trim())
            $req.Headers.Add("Accept", "application/json")
            $req.Headers.UserAgent.ParseAdd("Garuda-Threat-Observation/1.0")

            $resp = $client.SendAsync($req).GetAwaiter().GetResult()
            try {
                $body = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                if (-not $resp.IsSuccessStatusCode) {
                    $statusCode = [int]$resp.StatusCode
                    $errMsg = "HTTP $statusCode"
                    try {
                        $errJson = $body | ConvertFrom-Json
                        if ($errJson.errors -and $errJson.errors[0].detail) {
                            $errMsg = "$errMsg - $($errJson.errors[0].detail)"
                        }
                    } catch {}

                    Write-Host "[!] Gagal query AbuseIPDB: $(ConvertTo-SanitizedText $errMsg)" @penStyle

                    if ($statusCode -eq 401 -and $authAttempt -lt $maxAuthAttempts) {
                        $authAttempt++
                        Show-AbuseIpGuide -ChaStyle $chaStyle
                        $isUpdated = setEnv -KeyName 'ABUSEIPDB_API_KEY' -EnvPath $Config.EnvFilePath
                        if ($isUpdated -and -not [string]::IsNullOrWhiteSpace($env:ABUSEIPDB_API_KEY)) {
                            $apiKey = $env:ABUSEIPDB_API_KEY
                            continue
                        }
                    }
                    return $null
                }

                $parsed = $body | ConvertFrom-Json -ErrorAction Stop
                try {
                    [System.IO.File]::WriteAllText($cacheFile, $body, [System.Text.UTF8Encoding]::new($false))
                } catch {}

                return @{
                    Data        = $parsed.data
                    CacheStatus = "MISS"
                }
            }
            finally {
                $resp.Dispose()
                $req.Dispose()
            }
        }
    }
    catch {
        Write-Host "[!] Error koneksi AbuseIPDB: $(ConvertTo-SanitizedText $_.Exception.Message)" @penStyle
        return $null
    }
    finally {
        $client.Dispose()
        $handler.Dispose()
    }
}
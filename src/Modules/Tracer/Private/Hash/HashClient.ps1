function Get-VirusTotalFileReport {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Hash,

        [Parameter(Mandatory = $true)]
        [int]$CacheHours,

        [Parameter(Mandatory = $true)]
        [hashtable]$Config,

        [Parameter(Mandatory = $true)]
        [hashtable]$Styles
    )

    Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue

    $cha      = $Styles.Cha
    $pen      = $Styles.Pen
    $vtApiKey = $Config.ApiKey

    $vtCacheDir = Join-Path ([System.IO.Path]::GetTempPath()) "garuda_vt_hash_cache"
    if (-not (Test-Path $vtCacheDir)) {
        New-Item -Path $vtCacheDir -ItemType Directory -Force | Out-Null
    }
    $vtCacheFile = Join-Path $vtCacheDir "$($Hash)_vt.json"

    if (Test-Path $vtCacheFile) {
        $vtFileInfo = Get-Item $vtCacheFile
        if ($vtFileInfo.LastWriteTime -gt (Get-Date).AddHours(-$CacheHours)) {
            try {
                $vtCachedRaw = Get-Content -Path $vtCacheFile -Raw -ErrorAction Stop
                $vtCachedObj = $vtCachedRaw | ConvertFrom-Json -ErrorAction Stop
                $vtData      = if ($vtCachedObj.data) { $vtCachedObj.data } else { $vtCachedObj }
                return @{
                    NotFound    = $false
                    Data        = $vtData
                    CacheStatus = "HIT ($CacheHours h)"
                }
            }
            catch {
                # Cache corrupted, proceed with API query
            }
        }
    }

    $vtHandler = [System.Net.Http.HttpClientHandler]::new()
    $vtHandler.UseCookies = $false
    $vtClient = [System.Net.Http.HttpClient]::new($vtHandler)
    $vtClient.Timeout = [TimeSpan]::FromSeconds(10)
    $vtClient.MaxResponseContentBufferSize = 4MB

    $authAttempt = 0
    $maxAuthAttempts = 2

    try {
        while ($true) {
            $vtUriStr = "https://www.virustotal.com/api/v3/files/$([System.Uri]::EscapeDataString($Hash))"
            $vtReq = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $vtUriStr)
            $vtReq.Headers.Add("x-apikey", $vtApiKey.Trim())
            $vtReq.Headers.Add("Accept", "application/json")
            $vtReq.Headers.UserAgent.ParseAdd("Garuda-Threat-Observation/1.0")

            $vtResp = $vtClient.SendAsync($vtReq).GetAwaiter().GetResult()
            try {
                $vtBody = $vtResp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                $statusCode = [int]$vtResp.StatusCode

                if ($statusCode -eq 404) {
                    return @{
                        NotFound    = $true
                        Data        = $null
                        CacheStatus = "MISS"
                    }
                }
                elseif (-not $vtResp.IsSuccessStatusCode) {
                    if ($statusCode -eq 429) {
                        Write-Host "[!] VirusTotal API quota exhausted (HTTP 429). Please wait a while before trying again." @pen
                        return $null
                    }

                    $vtErrMsg = "HTTP $statusCode"
                    try {
                        $vtErrJson = $vtBody | ConvertFrom-Json
                        if ($vtErrJson.error -and $vtErrJson.error.message) {
                            $vtErrMsg = "$vtErrMsg - $($vtErrJson.error.message)"
                        }
                    } catch {}

                    Write-Host "[!] VirusTotal query failed: $(ConvertTo-HashSanitizedText $vtErrMsg)" @pen

                    if ($statusCode -eq 401 -and $authAttempt -lt $maxAuthAttempts) {
                        $authAttempt++
                        Show-VirusTotalGuide -ChaStyle $cha
                        $isUpdated = setEnv -KeyName 'VT_API_KEY' -EnvPath $Config.EnvFilePath
                        if ($isUpdated -and -not [string]::IsNullOrWhiteSpace($env:VT_API_KEY)) {
                            $vtApiKey = $env:VT_API_KEY
                            continue
                        }
                    }
                    return $null
                }

                $vtParsed = $vtBody | ConvertFrom-Json -ErrorAction Stop
                try {
                    [System.IO.File]::WriteAllText($vtCacheFile, $vtBody, [System.Text.UTF8Encoding]::new($false))
                } catch {}

                return @{
                    NotFound    = $false
                    Data        = $vtParsed.data
                    CacheStatus = "MISS"
                }
            }
            finally {
                $vtResp.Dispose()
                $vtReq.Dispose()
            }
        }
    }
    catch {
        Write-Host "[!] VirusTotal connection error: $(ConvertTo-HashSanitizedText $_.Exception.Message)" @pen
        return $null
    }
    finally {
        $vtClient.Dispose()
        $vtHandler.Dispose()
    }
}
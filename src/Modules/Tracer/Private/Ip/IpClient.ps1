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
    $apiKey   = if ($Config.ContainsKey('ApiKey')) { [string]$Config.ApiKey } else { '' }

    if ([string]::IsNullOrWhiteSpace($apiKey)) {
        Write-Host "[!] AbuseIPDB API key is empty or missing." @penStyle
        return $null
    }

    $localAppData = [Environment]::GetFolderPath('LocalApplicationData')
    $cacheDir = if (-not [string]::IsNullOrWhiteSpace($localAppData)) {
        [System.IO.Path]::Combine($localAppData, 'Garuda', 'abuseipdb_cache')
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
        [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), "garuda_abuseipdb_cache_$userTag")
    }

    if (-not (Test-Path -LiteralPath $cacheDir -PathType Container)) {
        New-Item -Path $cacheDir -ItemType Directory -Force | Out-Null
    }
    $safeFileKey = ($Ip -replace '[^a-zA-Z0-9._-]', '_') + "_${MaxAgeInDays}d.json"
    $cacheFile   = [System.IO.Path]::Combine($cacheDir, $safeFileKey)

    if (Test-Path -LiteralPath $cacheFile -PathType Leaf) {
        $fileInfo = Get-Item -LiteralPath $cacheFile
        if ($fileInfo.Length -gt 0 -and $fileInfo.LastWriteTimeUtc -gt [DateTime]::UtcNow.AddHours(-$CacheHours)) {
            try {
                $cachedRaw = [System.IO.File]::ReadAllText($cacheFile, [System.Text.Encoding]::UTF8)
                $cachedObj = $cachedRaw | ConvertFrom-Json -ErrorAction Stop
                $data      = $null

                if ($cachedObj -is [System.Management.Automation.PSCustomObject]) {
                    $dataProp = $cachedObj.PSObject.Properties['data']
                    if ($null -ne $dataProp -and $dataProp.Value -is [System.Management.Automation.PSCustomObject]) {
                        $data = $dataProp.Value
                    }
                    elseif ($null -ne $cachedObj.PSObject.Properties['abuseConfidenceScore']) {
                        $data = $cachedObj
                    }
                }

                if ($null -ne $data -and $null -ne $data.PSObject.Properties['abuseConfidenceScore']) {
                    return @{
                        Data        = $data
                        CacheStatus = "HIT ($CacheHours h)"
                    }
                }
            }
            catch {
                Write-Debug "AbuseIPDB cache invalid/corrupted for ${Ip}: $($_.Exception.Message)"
            }
        }
    }

    $handler         = $null
    $client          = $null
    $authAttempt     = 0
    $maxAuthAttempts = 2

    try {
        $handler = [System.Net.Http.HttpClientHandler]::new()
        $handler.UseCookies = $false
        $client = [System.Net.Http.HttpClient]::new($handler)
        $client.Timeout = [TimeSpan]::FromSeconds(10)
        $client.MaxResponseContentBufferSize = 8MB

        while ($true) {
            $req  = $null
            $resp = $null
            try {
                $trimmedKey = $apiKey.Trim()
                if ([string]::IsNullOrWhiteSpace($trimmedKey) -or $trimmedKey -match '[\x00-\x1F\x7F]') {
                    Write-Host "[!] AbuseIPDB API key is empty or contains invalid characters." @penStyle
                    return $null
                }

                $uriStr = "https://api.abuseipdb.com/api/v2/check?ipAddress=$([System.Uri]::EscapeDataString($Ip))&maxAgeInDays=$MaxAgeInDays&verbose=true"
                $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $uriStr)

                if (-not $req.Headers.TryAddWithoutValidation('Key', $trimmedKey)) {
                    Write-Host "[!] Failed to set AbuseIPDB API key request header." @penStyle
                    return $null
                }
                [void]$req.Headers.TryAddWithoutValidation('Accept', 'application/json')
                [void]$req.Headers.TryAddWithoutValidation('User-Agent', 'Garuda-Threat-Observation/1.0')

                $resp = $client.SendAsync($req).GetAwaiter().GetResult()
                $body = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()

                if (-not $resp.IsSuccessStatusCode) {
                    $statusCode = [int]$resp.StatusCode
                    $errMsg = "HTTP $statusCode"

                    if (-not [string]::IsNullOrWhiteSpace($body)) {
                        try {
                            $errJson = $body | ConvertFrom-Json -ErrorAction Stop
                            if ($errJson -is [System.Management.Automation.PSCustomObject]) {
                                $errProp = $errJson.PSObject.Properties['errors']
                                if ($null -ne $errProp -and $null -ne $errProp.Value) {
                                    $errItems = @($errProp.Value)
                                    if ($errItems.Count -gt 0 -and $errItems[0] -is [System.Management.Automation.PSCustomObject]) {
                                        $detailProp = $errItems[0].PSObject.Properties['detail']
                                        if ($null -ne $detailProp -and -not [string]::IsNullOrWhiteSpace([string]$detailProp.Value)) {
                                            $errMsg = "$errMsg - $($detailProp.Value)"
                                        }
                                    }
                                }
                            }
                        }
                        catch { }
                    }

                    Write-Host "[!] Gagal query AbuseIPDB: $(ConvertTo-SanitizedText $errMsg)" @penStyle

                    if ($statusCode -eq 401 -and $authAttempt -lt $maxAuthAttempts) {
                        $envFilePath  = if ($Config.ContainsKey('EnvFilePath'))  { [string]$Config.EnvFilePath }  else { $null }
                        $setEnvScript = if ($Config.ContainsKey('SetEnvScript')) { [string]$Config.SetEnvScript } else { $null }

                        if (-not (Get-Command -Name 'setEnv' -ErrorAction SilentlyContinue) -and
                            -not [string]::IsNullOrWhiteSpace($setEnvScript) -and
                            (Test-Path -LiteralPath $setEnvScript -PathType Leaf)) {
                            . $setEnvScript
                        }

                        if (-not [string]::IsNullOrWhiteSpace($envFilePath) -and
                            (Get-Command -Name 'setEnv' -ErrorAction SilentlyContinue)) {
                            $authAttempt++
                            Show-AbuseIpGuide -ChaStyle $chaStyle
                            $isUpdated = setEnv -KeyName 'ABUSEIPDB_API_KEY' -EnvPath $envFilePath
                            if ($isUpdated -and -not [string]::IsNullOrWhiteSpace($env:ABUSEIPDB_API_KEY)) {
                                $apiKey = $env:ABUSEIPDB_API_KEY
                                continue
                            }
                        }
                    }
                    return $null
                }

                $parsed = if (-not [string]::IsNullOrWhiteSpace($body)) {
                    $body | ConvertFrom-Json -ErrorAction Stop
                }
                else {
                    $null
                }

                $data = $null
                if ($parsed -is [System.Management.Automation.PSCustomObject]) {
                    $dataProp = $parsed.PSObject.Properties['data']
                    if ($null -ne $dataProp -and $dataProp.Value -is [System.Management.Automation.PSCustomObject] -and
                        $null -ne $dataProp.Value.PSObject.Properties['abuseConfidenceScore']) {
                        $data = $dataProp.Value
                    }
                }

                if ($null -eq $data) {
                    Write-Host "[!] Gagal query AbuseIPDB: Format respons API tidak sesuai." @penStyle
                    return $null
                }

                $tmpCache = "$cacheFile.$PID.tmp"
                try {
                    [System.IO.File]::WriteAllText($tmpCache, $body, [System.Text.UTF8Encoding]::new($false))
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
                    Write-Debug "AbuseIPDB cache write failed: $($_.Exception.Message)"
                }

                return @{
                    Data        = $data
                    CacheStatus = 'MISS'
                }
            }
            finally {
                if ($null -ne $resp) { $resp.Dispose() }
                if ($null -ne $req)  { $req.Dispose() }
            }
        }
    }
    catch {
        Write-Host "[!] Error koneksi AbuseIPDB: $(ConvertTo-SanitizedText $_.Exception.Message)" @penStyle
        return $null
    }
    finally {
        if ($null -ne $client)  { $client.Dispose() }
        if ($null -ne $handler) { $handler.Dispose() }
    }
}
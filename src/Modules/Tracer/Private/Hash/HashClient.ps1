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
    $vtApiKey = if ($Config.ContainsKey('ApiKey')) { [string]$Config.ApiKey } else { '' }

    if ([string]::IsNullOrWhiteSpace($vtApiKey)) {
        Write-Host "[!] VirusTotal API key is empty or missing." @pen
        return $null
    }

    $localAppData = [Environment]::GetFolderPath('LocalApplicationData')
    $vtCacheDir = if (-not [string]::IsNullOrWhiteSpace($localAppData)) {
        [System.IO.Path]::Combine($localAppData, 'Garuda', 'vt_hash_cache')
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
        [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), "garuda_vt_hash_cache_$userTag")
    }

    if (-not (Test-Path -LiteralPath $vtCacheDir -PathType Container)) {
        New-Item -Path $vtCacheDir -ItemType Directory -Force | Out-Null
    }
    $vtCacheFile = [System.IO.Path]::Combine($vtCacheDir, "${Hash}_vt.json")

    if (Test-Path -LiteralPath $vtCacheFile -PathType Leaf) {
        $vtFileInfo = Get-Item -LiteralPath $vtCacheFile
        if ($vtFileInfo.Length -gt 0 -and $vtFileInfo.LastWriteTimeUtc -gt [DateTime]::UtcNow.AddHours(-$CacheHours)) {
            try {
                $vtCachedRaw = [System.IO.File]::ReadAllText($vtCacheFile, [System.Text.Encoding]::UTF8)
                $vtCachedObj = $vtCachedRaw | ConvertFrom-Json -ErrorAction Stop
                $vtData      = $null

                if ($vtCachedObj -is [System.Management.Automation.PSCustomObject]) {
                    $dataProp = $vtCachedObj.PSObject.Properties['data']
                    if ($null -ne $dataProp -and $dataProp.Value -is [System.Management.Automation.PSCustomObject]) {
                        $vtData = $dataProp.Value
                    }
                    elseif ($null -ne $vtCachedObj.PSObject.Properties['attributes']) {
                        $vtData = $vtCachedObj
                    }
                }

                if ($null -ne $vtData) {
                    $attrProp = $vtData.PSObject.Properties['attributes']
                    if ($null -ne $attrProp -and $attrProp.Value -is [System.Management.Automation.PSCustomObject]) {
                        return @{
                            NotFound    = $false
                            Data        = $vtData
                            CacheStatus = "HIT ($CacheHours h)"
                        }
                    }
                }
            }
            catch {
                Write-Debug "VirusTotal cache invalid/corrupted for ${Hash}: $($_.Exception.Message)"
            }
        }
    }

    $vtHandler       = $null
    $vtClient        = $null
    $authAttempt     = 0
    $maxAuthAttempts = 2

    try {
        $vtHandler = [System.Net.Http.HttpClientHandler]::new()
        $vtHandler.UseCookies = $false
        $vtClient = [System.Net.Http.HttpClient]::new($vtHandler)
        $vtClient.Timeout = [TimeSpan]::FromSeconds(10)
        $vtClient.MaxResponseContentBufferSize = 4MB

        while ($true) {
            $vtReq  = $null
            $vtResp = $null
            try {
                $trimmedKey = $vtApiKey.Trim()
                if ([string]::IsNullOrWhiteSpace($trimmedKey) -or $trimmedKey -match '[\x00-\x1F\x7F]') {
                    Write-Host "[!] VirusTotal API key is empty or contains invalid characters." @pen
                    return $null
                }

                $vtUriStr = "https://www.virustotal.com/api/v3/files/$([System.Uri]::EscapeDataString($Hash))"
                $vtReq = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $vtUriStr)

                if (-not $vtReq.Headers.TryAddWithoutValidation('x-apikey', $trimmedKey)) {
                    Write-Host "[!] Failed to set VirusTotal API key request header." @pen
                    return $null
                }
                [void]$vtReq.Headers.TryAddWithoutValidation('Accept', 'application/json')
                [void]$vtReq.Headers.TryAddWithoutValidation('User-Agent', 'Garuda-Threat-Observation/1.0')

                $vtResp = $vtClient.SendAsync($vtReq).GetAwaiter().GetResult()
                $statusCode = [int]$vtResp.StatusCode

                if ($statusCode -eq 404) {
                    return @{
                        NotFound    = $true
                        Data        = $null
                        CacheStatus = 'MISS'
                    }
                }

                $vtBody = $vtResp.Content.ReadAsStringAsync().GetAwaiter().GetResult()

                if (-not $vtResp.IsSuccessStatusCode) {
                    if ($statusCode -eq 429) {
                        Write-Host "[!] VirusTotal API quota exhausted (HTTP 429). Please wait a while before trying again." @pen
                        return $null
                    }

                    $vtErrMsg = "HTTP $statusCode"
                    if (-not [string]::IsNullOrWhiteSpace($vtBody)) {
                        try {
                            $vtErrJson = $vtBody | ConvertFrom-Json -ErrorAction Stop
                            if ($vtErrJson -is [System.Management.Automation.PSCustomObject]) {
                                $errProp = $vtErrJson.PSObject.Properties['error']
                                if ($null -ne $errProp -and $errProp.Value -is [System.Management.Automation.PSCustomObject]) {
                                    $msgProp = $errProp.Value.PSObject.Properties['message']
                                    if ($null -ne $msgProp -and -not [string]::IsNullOrWhiteSpace([string]$msgProp.Value)) {
                                        $vtErrMsg = "$vtErrMsg - $($msgProp.Value)"
                                    }
                                }
                            }
                        }
                        catch { }
                    }

                    Write-Host "[!] VirusTotal query failed: $(ConvertTo-HashSanitizedText $vtErrMsg)" @pen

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
                            Show-VirusTotalGuide -ChaStyle $cha
                            $isUpdated = setEnv -KeyName 'VT_API_KEY' -EnvPath $envFilePath
                            if ($isUpdated -and -not [string]::IsNullOrWhiteSpace($env:VT_API_KEY)) {
                                $vtApiKey = $env:VT_API_KEY
                                continue
                            }
                        }
                    }
                    return $null
                }

                $vtParsed = if (-not [string]::IsNullOrWhiteSpace($vtBody)) {
                    $vtBody | ConvertFrom-Json -ErrorAction Stop
                }
                else {
                    $null
                }

                $vtData = $null
                if ($vtParsed -is [System.Management.Automation.PSCustomObject]) {
                    $dataProp = $vtParsed.PSObject.Properties['data']
                    if ($null -ne $dataProp -and $dataProp.Value -is [System.Management.Automation.PSCustomObject]) {
                        $attrProp = $dataProp.Value.PSObject.Properties['attributes']
                        if ($null -ne $attrProp -and $attrProp.Value -is [System.Management.Automation.PSCustomObject]) {
                            $vtData = $dataProp.Value
                        }
                    }
                }

                if ($null -eq $vtData) {
                    Write-Host "[!] VirusTotal returned an unexpected response format." @pen
                    return $null
                }

                $tmpCache = "$vtCacheFile.$PID.tmp"
                try {
                    [System.IO.File]::WriteAllText($tmpCache, $vtBody, [System.Text.UTF8Encoding]::new($false))
                    if (Test-Path -LiteralPath $vtCacheFile -PathType Leaf) {
                        [System.IO.File]::Replace($tmpCache, $vtCacheFile, $null)
                    }
                    else {
                        [System.IO.File]::Move($tmpCache, $vtCacheFile)
                    }
                }
                catch {
                    if (Test-Path -LiteralPath $tmpCache) {
                        Remove-Item -LiteralPath $tmpCache -Force -ErrorAction SilentlyContinue
                    }
                    Write-Debug "VirusTotal cache write failed: $($_.Exception.Message)"
                }

                return @{
                    NotFound    = $false
                    Data        = $vtData
                    CacheStatus = 'MISS'
                }
            }
            finally {
                if ($null -ne $vtResp) { $vtResp.Dispose() }
                if ($null -ne $vtReq)  { $vtReq.Dispose() }
            }
        }
    }
    catch {
        Write-Host "[!] VirusTotal connection error: $(ConvertTo-HashSanitizedText $_.Exception.Message)" @pen
        return $null
    }
    finally {
        if ($null -ne $vtClient)  { $vtClient.Dispose() }
        if ($null -ne $vtHandler) { $vtHandler.Dispose() }
    }
}
function Test-ValidEmailAddress {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Address,

        [hashtable]$PenStyle = @{}
    )

    $trimmed  = $Address.Trim().ToLowerInvariant()
    $atIndex  = $trimmed.IndexOf('@')
    $isFormatOk = (
        $trimmed.Length -le 254 -and
        $atIndex -ge 1 -and
        $atIndex -le 64 -and
        $trimmed -match '\A[a-z0-9!#$%&''*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&''*+/=?^_`{|}~-]+)*@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z'
    )

    if (-not $isFormatOk) {
        Write-Host "[!] Invalid email address format: '$Address'" @PenStyle
        return $null
    }

    return $trimmed
}

function Get-ContactInfo {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Address
    )

    $normalized = $Address.Trim().ToLowerInvariant()
    $parts      = $normalized -split '@', 2
    $localPart  = $parts[0]
    $domain     = $parts[1]

    $baseUser = ($localPart -split '\+', 2)[0]
    if ($domain -in @('gmail.com', 'googlemail.com')) {
        $cleanUser = $baseUser.Replace('.', '')
        $canonical = "$cleanUser@gmail.com"
    }
    else {
        $cleanUser = $baseUser
        $canonical = "$baseUser@$domain"
    }

    $rolePrefixes = [System.Collections.Generic.HashSet[string]]::new([string[]]@(
        'admin', 'administrator', 'info', 'support', 'help', 'sales',
        'marketing', 'hr', 'hrd', 'contact', 'billing', 'security',
        'abuse', 'postmaster', 'webmaster', 'noreply', 'no-reply', 'office', 'cs'
    ), [System.StringComparer]::OrdinalIgnoreCase)
    $accountRole = if ($rolePrefixes.Contains($cleanUser)) { 'Role-Based' } else { 'Personal' }

    $providerMap = @{
        'gmail.com'         = 'Public Webmail (Google)'
        'googlemail.com'    = 'Public Webmail (Google)'
        'yahoo.com'         = 'Public Webmail (Yahoo)'
        'yahoo.co.id'       = 'Public Webmail (Yahoo)'
        'ymail.com'         = 'Public Webmail (Yahoo)'
        'outlook.com'       = 'Public Webmail (Microsoft)'
        'hotmail.com'       = 'Public Webmail (Microsoft)'
        'live.com'          = 'Public Webmail (Microsoft)'
        'msn.com'           = 'Public Webmail (Microsoft)'
        'icloud.com'        = 'Public Webmail (Apple)'
        'me.com'            = 'Public Webmail (Apple)'
        'mac.com'           = 'Public Webmail (Apple)'
        'proton.me'         = 'Privacy-Focused Email'
        'protonmail.com'    = 'Privacy-Focused Email'
        'pm.me'             = 'Privacy-Focused Email'
        'tuta.io'           = 'Privacy-Focused Email'
        'tutanota.com'      = 'Privacy-Focused Email'
        'mailinator.com'    = 'Disposable / Burner Email'
        'guerrillamail.com' = 'Disposable / Burner Email'
        'tempmail.com'      = 'Disposable / Burner Email'
        '10minutemail.com'  = 'Disposable / Burner Email'
        'yopmail.com'       = 'Disposable / Burner Email'
        'trashmail.com'     = 'Disposable / Burner Email'
        'sharklasers.com'   = 'Disposable / Burner Email'
        'getnada.com'       = 'Disposable / Burner Email'
        'dispostable.com'   = 'Disposable / Burner Email'
    }
    $providerType = if ($providerMap.ContainsKey($domain)) { $providerMap[$domain] } else { 'Custom / Organizational Domain' }

    $gravatarResult = [PSCustomObject]@{
        Found       = $false
        DisplayName = $null
        Username    = $null
        Location    = $null
        ProfileUrl  = $null
    }

    $pgpResult = [PSCustomObject]@{
        Found   = $false
        UserId  = $null
        Created = $null
    }

    if ($null -eq $script:GarudaEmailHttpClient) {
        $handler = [System.Net.Http.SocketsHttpHandler]::new()
        $handler.PooledConnectionLifetime = [System.TimeSpan]::FromMinutes(2)
        $handler.AutomaticDecompression   = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate
        $client = [System.Net.Http.HttpClient]::new($handler)
        $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
        $client.MaxResponseContentBufferSize = 2MB
        $script:GarudaEmailHttpClient = $client
    }
    $httpClient = $script:GarudaEmailHttpClient

    $gravReq  = $null; $gravCts  = $null; $gravTask = $null; $gravResp = $null
    $pgpReq   = $null; $pgpCts   = $null; $pgpTask  = $null; $pgpResp  = $null

    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($normalized))
        $emailHash = [System.BitConverter]::ToString($hashBytes).Replace('-', '').ToLowerInvariant()
        $gravUri   = "https://en.gravatar.com/$emailHash.json"

        $gravReq  = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $gravUri)
        [void]$gravReq.Headers.TryAddWithoutValidation('User-Agent', 'Garuda-OSINT/1.0')
        $gravCts  = [System.Threading.CancellationTokenSource]::new([System.TimeSpan]::FromSeconds(8))
        $gravTask = $httpClient.SendAsync(
            $gravReq,
            [System.Net.Http.HttpCompletionOption]::ResponseContentRead,
            $gravCts.Token
        )
    }
    catch {
        Write-Debug "Gravatar request init failed: $($_.Exception.Message)"
    }
    finally {
        $sha256.Dispose()
    }

    try {
        $encodedEmail = [System.Uri]::EscapeDataString($normalized)
        $pgpUri       = "https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search=$encodedEmail"

        $pgpReq  = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $pgpUri)
        [void]$pgpReq.Headers.TryAddWithoutValidation('User-Agent', 'Garuda-OSINT/1.0')
        $pgpCts  = [System.Threading.CancellationTokenSource]::new([System.TimeSpan]::FromSeconds(8))
        $pgpTask = $httpClient.SendAsync(
            $pgpReq,
            [System.Net.Http.HttpCompletionOption]::ResponseContentRead,
            $pgpCts.Token
        )
    }
    catch {
        Write-Debug "OpenPGP request init failed: $($_.Exception.Message)"
    }

    try {
        if ($null -ne $gravTask) {
            $gravResp = $gravTask.GetAwaiter().GetResult()
            if ($gravResp.IsSuccessStatusCode) {
                $gravBody     = $gravResp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                $gravResponse = $gravBody | ConvertFrom-Json -ErrorAction Stop
                if ($null -ne $gravResponse -and $gravResponse.entry -and @($gravResponse.entry).Count -gt 0) {
                    $entry = @($gravResponse.entry)[0]
                    $gravatarResult.Found       = $true
                    $gravatarResult.DisplayName = $entry.displayName
                    $gravatarResult.Username    = $entry.preferredUsername
                    $gravatarResult.Location    = $entry.currentLocation
                    $gravatarResult.ProfileUrl  = $entry.profileUrl
                }
            }
        }
    }
    catch {
        Write-Debug "Gravatar lookup failed: $($_.Exception.Message)"
    }
    finally {
        if ($null -ne $gravResp) { $gravResp.Dispose() }
        if ($null -ne $gravReq)  { $gravReq.Dispose() }
        if ($null -ne $gravCts)  { $gravCts.Dispose() }
    }

    try {
        if ($null -ne $pgpTask) {
            $pgpResp = $pgpTask.GetAwaiter().GetResult()
            if ($pgpResp.IsSuccessStatusCode) {
                $pgpBody = $pgpResp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                if (-not [string]::IsNullOrWhiteSpace($pgpBody) -and $pgpBody -match '(?m)^pub:') {
                    $nowUnix     = [System.DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
                    $bestKey     = $null
                    $fallbackKey = $null
                    $currentKey  = $null

                    foreach ($line in ($pgpBody -split '\r?\n')) {
                        if ($line -match '\Apub:') {
                            $cols    = $line.Split(':')
                            $created = $null
                            $isValid = $true

                            if ($cols.Count -ge 5 -and -not [string]::IsNullOrWhiteSpace($cols[4])) {
                                $epoch = 0L
                                if ([long]::TryParse($cols[4], [ref]$epoch) -and $epoch -gt 0) {
                                    try {
                                        $created = [System.DateTimeOffset]::FromUnixTimeSeconds($epoch).UtcDateTime.ToString('yyyy-MM-dd')
                                    }
                                    catch { }
                                }
                            }

                            if ($cols.Count -ge 6 -and -not [string]::IsNullOrWhiteSpace($cols[5])) {
                                $expEpoch = 0L
                                if ([long]::TryParse($cols[5], [ref]$expEpoch) -and $expEpoch -gt 0 -and $expEpoch -lt $nowUnix) {
                                    $isValid = $false
                                }
                            }

                            if ($cols.Count -ge 7 -and $cols[6] -match '[rde]') {
                                $isValid = $false
                            }

                            $currentKey = [PSCustomObject]@{
                                Found   = $true
                                UserId  = $null
                                Created = $created
                                IsValid = $isValid
                            }

                            if ($null -eq $fallbackKey) { $fallbackKey = $currentKey }
                            if ($isValid -and $null -eq $bestKey) { $bestKey = $currentKey }
                        }
                        elseif ($null -ne $currentKey -and $null -eq $currentKey.UserId -and $line -match '\Auid:([^:]+)(?::|\z)') {
                            $rawUid = $Matches[1]
                            try {
                                $currentKey.UserId = [System.Uri]::UnescapeDataString($rawUid)
                            }
                            catch {
                                $currentKey.UserId = $rawUid
                            }

                            if ($null -ne $bestKey -and $null -ne $bestKey.UserId) {
                                break
                            }
                        }
                    }

                    $selectedKey = if ($null -ne $bestKey) { $bestKey } else { $fallbackKey }
                    if ($null -ne $selectedKey) {
                        $pgpResult.Found   = $true
                        $pgpResult.UserId  = $selectedKey.UserId
                        $pgpResult.Created = $selectedKey.Created
                    }
                }
            }
        }
    }
    catch {
        Write-Debug "OpenPGP lookup failed: $($_.Exception.Message)"
    }
    finally {
        if ($null -ne $pgpResp) { $pgpResp.Dispose() }
        if ($null -ne $pgpReq)  { $pgpReq.Dispose() }
        if ($null -ne $pgpCts)  { $pgpCts.Dispose() }
    }

    return [PSCustomObject]@{
        Username     = $localPart
        Canonical    = $canonical
        AccountRole  = $accountRole
        ProviderType = $providerType
        Gravatar     = $gravatarResult
        PGP          = $pgpResult
    }
}
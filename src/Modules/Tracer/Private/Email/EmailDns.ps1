function Get-NetworkConnection {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidatePattern('\A[^@\s]+@[^@\s]+\.[^@\s]+\z')]
        [string]$Address
    )

    $normalized = $Address.Trim().ToLowerInvariant()
    $domain     = ($normalized -split '@', 2)[1]

    $osPlatform = if ($null -ne $IsWindows -and $IsWindows) { 'Windows' }
    elseif ($null -ne $IsLinux -and $IsLinux) { 'Linux' }
    elseif ($null -ne $IsMacOS -and $IsMacOS) { 'macOS' }
    elseif ($env:OS -eq 'Windows_NT') { 'Windows' }
    else { 'Unknown' }

    $hasDig             = $null -ne (Get-Command -Name 'dig' -ErrorAction SilentlyContinue)
    $hasResolveDnsName  = ($osPlatform -eq 'Windows') -and ($null -ne (Get-Command -Name 'Resolve-DnsName' -ErrorAction SilentlyContinue))

    if ($null -eq $script:GarudaEmailHttpClient) {
        $handler = [System.Net.Http.SocketsHttpHandler]::new()
        $handler.PooledConnectionLifetime = [System.TimeSpan]::FromMinutes(2)
        $handler.AutomaticDecompression   = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate
        $client = [System.Net.Http.HttpClient]::new($handler)
        $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
        $client.MaxResponseContentBufferSize = 2MB
        $script:GarudaEmailHttpClient = $client
    }

    $InvokeDigParser = {
        param ([string]$QueryName, [string]$RecordType, [string]$DnsServer = '')

        $isValidArg = if ($RecordType -eq 'PTR') {
            $parsedPtrIp = $null
            [System.Net.IPAddress]::TryParse($QueryName, [ref]$parsedPtrIp)
        }
        else {
            $QueryName -match '\A[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?(?:\.[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)*\.?\z'
        }
        if (-not $isValidArg) { return @() }

        $digArgs = [System.Collections.Generic.List[string]]::new()
        $digArgs.Add('+short')
        $digArgs.Add('+time=3')
        $digArgs.Add('+tries=1')

        if (-not [string]::IsNullOrWhiteSpace($DnsServer)) {
            $parsedSrv = $null
            if (-not [System.Net.IPAddress]::TryParse($DnsServer, [ref]$parsedSrv)) { return @() }
            $digArgs.Add("@$DnsServer")
        }

        if ($RecordType -eq 'PTR') {
            $digArgs.Add('-x')
            $digArgs.Add($QueryName)
        }
        else {
            $digArgs.Add($RecordType)
            $digArgs.Add($QueryName)
        }

        $global:LASTEXITCODE = 0
        $rawLines = & dig @digArgs 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $rawLines) { return @() }

        $parsed = [System.Collections.Generic.List[object]]::new()
        foreach ($line in $rawLines) {
            $cleanLine = ([string]$line).Trim()
            if ([string]::IsNullOrWhiteSpace($cleanLine) -or $cleanLine.StartsWith(';')) { continue }

            switch ($RecordType) {
                'MX' {
                    if ($cleanLine -match '\A(\d+)\s+(.+)\z') {
                        $parsed.Add([PSCustomObject]@{ Type = 'MX'; Preference = [int]$Matches[1]; NameExchange = $Matches[2].Trim() })
                    }
                }
                'A' {
                    $parsedA = $null
                    if ([System.Net.IPAddress]::TryParse($cleanLine, [ref]$parsedA) -and
                        $parsedA.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                        $parsed.Add([PSCustomObject]@{ Type = 'A'; IPAddress = $cleanLine })
                    }
                }
                'PTR' {
                    $parsed.Add([PSCustomObject]@{ Type = 'PTR'; NameHost = $cleanLine })
                }
                'TXT' {
                    $txtClean = ($cleanLine -replace '\A"|"\z', '' -replace '"\s+"', '').Trim()
                    $parsed.Add([PSCustomObject]@{ Type = 'TXT'; Text = $txtClean })
                }
            }
        }
        return $parsed.ToArray()
    }

    $InvokeDohQuery = {
        param ([string]$QueryName, [string]$RecordType)

        $dohName = $QueryName
        if ($RecordType -eq 'PTR') {
            $parsedPtr = $null
            if ([System.Net.IPAddress]::TryParse($QueryName, [ref]$parsedPtr) -and
                $parsedPtr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                $b = $parsedPtr.GetAddressBytes()
                $dohName = "$($b[3]).$($b[2]).$($b[1]).$($b[0]).in-addr.arpa"
            }
        }

        $dohUri = "https://cloudflare-dns.com/dns-query?name=$([System.Uri]::EscapeDataString($dohName))&type=$RecordType"
        $req    = $null
        $cts    = $null
        $resp   = $null
        try {
            $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $dohUri)
            [void]$req.Headers.TryAddWithoutValidation('Accept', 'application/dns-json')
            [void]$req.Headers.TryAddWithoutValidation('User-Agent', 'Garuda-OSINT/1.0')
            $cts  = [System.Threading.CancellationTokenSource]::new([System.TimeSpan]::FromSeconds(8))
            $resp = $script:GarudaEmailHttpClient.SendAsync(
                $req,
                [System.Net.Http.HttpCompletionOption]::ResponseContentRead,
                $cts.Token
            ).GetAwaiter().GetResult()

            if (-not $resp.IsSuccessStatusCode) { return @() }
            $body = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            if ([string]::IsNullOrWhiteSpace($body)) { return @() }

            $res = $body | ConvertFrom-Json -ErrorAction Stop
            if ($null -eq $res -or -not $res.Answer) { return @() }

            $parsed = [System.Collections.Generic.List[object]]::new()
            foreach ($ans in $res.Answer) {
                switch ($ans.type) {
                    15 {
                        if ($RecordType -eq 'MX' -and ([string]$ans.data) -match '\A(\d+)\s+(.+)\z') {
                            $parsed.Add([PSCustomObject]@{ Type = 'MX'; Preference = [int]$Matches[1]; NameExchange = $Matches[2].Trim() })
                        }
                    }
                    1 {
                        if ($RecordType -eq 'A') {
                            $parsed.Add([PSCustomObject]@{ Type = 'A'; IPAddress = ([string]$ans.data).Trim() })
                        }
                    }
                    12 {
                        if ($RecordType -eq 'PTR') {
                            $parsed.Add([PSCustomObject]@{ Type = 'PTR'; NameHost = ([string]$ans.data).Trim() })
                        }
                    }
                    16 {
                        if ($RecordType -eq 'TXT') {
                            $txtClean = (([string]$ans.data) -replace '\A"|"\z', '' -replace '"\s+"', '').Trim()
                            $parsed.Add([PSCustomObject]@{ Type = 'TXT'; Text = $txtClean })
                        }
                    }
                }
            }
            return $parsed.ToArray()
        }
        catch {
            Write-Debug "DoH query failed for ${QueryName} (${RecordType}): $($_.Exception.Message)"
            return @()
        }
        finally {
            if ($null -ne $resp) { $resp.Dispose() }
            if ($null -ne $req)  { $req.Dispose() }
            if ($null -ne $cts)  { $cts.Dispose() }
        }
    }

    $InvokeDnsQuery = {
        param ([string]$QueryName, [string]$RecordType)

        switch ($osPlatform) {
            'Windows' {
                if (-not $hasResolveDnsName) {
                    return (& $InvokeDohQuery -QueryName $QueryName -RecordType $RecordType)
                }

                $raw = $null
                try {
                    $raw = Resolve-DnsName -Name $QueryName -Type $RecordType -DnsOnly -ErrorAction Stop
                }
                catch {
                    try {
                        $raw = Resolve-DnsName -Name $QueryName -Type $RecordType -Server '1.1.1.1' -DnsOnly -ErrorAction Stop
                    }
                    catch { return @() }
                }

                $normalizedRecords = [System.Collections.Generic.List[object]]::new()
                foreach ($r in ($raw | Where-Object { $_.QueryType -eq $RecordType })) {
                    switch ($RecordType) {
                        'MX'  { $normalizedRecords.Add([PSCustomObject]@{ Type = 'MX'; Preference = $r.Preference; NameExchange = $r.NameExchange }) }
                        'A'   { $normalizedRecords.Add([PSCustomObject]@{ Type = 'A'; IPAddress = $r.IPAddress }) }
                        'PTR' { $normalizedRecords.Add([PSCustomObject]@{ Type = 'PTR'; NameHost = $r.NameHost }) }
                        'TXT' { $normalizedRecords.Add([PSCustomObject]@{ Type = 'TXT'; Text = ($r.Strings -join '').Trim() }) }
                    }
                }
                return $normalizedRecords.ToArray()
            }
            'macOS' {
                if ($hasDig) {
                    $res = @(& $InvokeDigParser -QueryName $QueryName -RecordType $RecordType)
                    if ($res.Count -eq 0) { $res = @(& $InvokeDigParser -QueryName $QueryName -RecordType $RecordType -DnsServer '1.1.1.1') }
                    if ($res.Count -gt 0) { return $res }
                }
                return (& $InvokeDohQuery -QueryName $QueryName -RecordType $RecordType)
            }
            'Linux' {
                if ($hasDig) {
                    $res = @(& $InvokeDigParser -QueryName $QueryName -RecordType $RecordType)
                    if ($res.Count -eq 0) { $res = @(& $InvokeDigParser -QueryName $QueryName -RecordType $RecordType -DnsServer '1.1.1.1') }
                    if ($res.Count -gt 0) { return $res }
                }
                return (& $InvokeDohQuery -QueryName $QueryName -RecordType $RecordType)
            }
            default {
                return (& $InvokeDohQuery -QueryName $QueryName -RecordType $RecordType)
            }
        }
    }

    $mxRecords = @(
        & $InvokeDnsQuery -QueryName $domain -RecordType 'MX' |
        Where-Object { -not [string]::IsNullOrWhiteSpace(([string]$_.NameExchange).TrimEnd('.')) } |
        Sort-Object Preference
    )

    if ($mxRecords.Count -eq 0) {
        return [PSCustomObject]@{
            Platform    = $osPlatform
            Domain      = $domain
            HasMX       = $false
            MXCount     = 0
            PrimaryMX   = $null
            PrimaryMXIP = $null
            ReverseDNS  = $null
            Provider    = 'None (No MX Record)'
            SPF         = 'Not checked'
            DMARC       = 'Not checked'
            MTASTS      = 'Not checked'
            Error       = $null
        }
    }

    $primaryMx = ([string]$mxRecords[0].NameExchange).TrimEnd('.').ToLowerInvariant()

    $provider = switch -Wildcard ($primaryMx) {
        '*.google.com'             { 'Google Mail / Workspace'; break }
        '*.googlemail.com'         { 'Google Mail / Workspace'; break }
        '*.protection.outlook.com' { 'Microsoft 365 (Exchange Online)'; break }
        '*.mail.eo.outlook.com'    { 'Microsoft 365 (Exchange Online)'; break }
        '*.zoho.com'               { 'Zoho Mail'; break }
        '*.zoho.eu'                { 'Zoho Mail (EU)'; break }
        '*.zoho.in'                { 'Zoho Mail (IN)'; break }
        '*.protonmail.ch'          { 'Proton Mail'; break }
        '*.mx.cloudflare.net'      { 'Cloudflare Email Routing'; break }
        '*.yahoodns.net'           { 'Yahoo Mail Infrastructure'; break }
        '*.icloud.com'             { 'Apple iCloud Mail'; break }
        '*.mimecast.com'           { 'Mimecast Secure Email Gateway'; break }
        '*.pphosted.com'           { 'Proofpoint Email Protection'; break }
        '*.barracudanetworks.com'  { 'Barracuda Email Security'; break }
        '*.secureserver.net'       { 'GoDaddy / Secureserver'; break }
        '*.yandex.net'             { 'Yandex 360 Mail'; break }
        '*.yandex.ru'              { 'Yandex 360 Mail'; break }
        default                    { 'Custom / Self-Hosted Mail Server' }
    }

    $primaryMxIp = $null
    $reverseDns  = $null

    $firstA = & $InvokeDnsQuery -QueryName $primaryMx -RecordType 'A' | Select-Object -First 1
    $parsedMxIp = $null
    if ($firstA -and $firstA.IPAddress -and [System.Net.IPAddress]::TryParse($firstA.IPAddress, [ref]$parsedMxIp)) {
        $primaryMxIp = $firstA.IPAddress
        $firstPtr    = & $InvokeDnsQuery -QueryName $primaryMxIp -RecordType 'PTR' | Select-Object -First 1
        if ($firstPtr -and $firstPtr.NameHost) {
            $reverseDns = ([string]$firstPtr.NameHost).TrimEnd('.').ToLowerInvariant()
        }
    }

    $rootTxt    = & $InvokeDnsQuery -QueryName $domain -RecordType 'TXT'
    $spfMatches = [System.Collections.Generic.List[string]]::new()
    foreach ($rec in $rootTxt) {
        if ($rec.Text -match '\Av=spf1(?:\s|\z)') {
            $spfMatches.Add($rec.Text)
        }
    }
    $spfStatus = if ($spfMatches.Count -eq 0) {
        'Missing'
    }
    elseif ($spfMatches.Count -gt 1) {
        'Invalid / Multiple SPF (PermError)'
    }
    else {
        $spfText = $spfMatches[0]
        if ($spfText -match '(?<!\S)-all(?:\s|\z)')        { 'Present / -all' }
        elseif ($spfText -match '(?<!\S)~all(?:\s|\z)')    { 'Present / ~all' }
        elseif ($spfText -match '(?<!\S)\?all(?:\s|\z)')   { 'Present / ?all' }
        elseif ($spfText -match '(?<!\S)\+?all(?:\s|\z)')  { 'Weak / +all' }
        elseif ($spfText -match '\bredirect=([^\s]+)')     { "Present / redirect ($($Matches[1]))" }
        else                                               { 'Present' }
    }

    $dmarcTxt     = & $InvokeDnsQuery -QueryName "_dmarc.$domain" -RecordType 'TXT'
    $dmarcMatches = [System.Collections.Generic.List[string]]::new()
    foreach ($rec in $dmarcTxt) {
        if ($rec.Text -match '\Av=DMARC1(?:\s|;|\z)') {
            $dmarcMatches.Add($rec.Text)
        }
    }
    $dmarcStatus = if ($dmarcMatches.Count -eq 0) {
        'Missing'
    }
    elseif ($dmarcMatches.Count -gt 1) {
        'Invalid / Multiple DMARC'
    }
    else {
        if ($dmarcMatches[0] -match '\bp=([a-zA-Z]+)') { "p=$($Matches[1].ToLowerInvariant())" }
        else                                           { 'Present' }
    }

    $mtastsStatus = 'Not configured'
    $mtastsTxt    = & $InvokeDnsQuery -QueryName "_mta-sts.$domain" -RecordType 'TXT'
    foreach ($rec in $mtastsTxt) {
        if ($rec.Text -match '\Av=STSv1(?:\s|;|\z)') {
            $mtastsStatus = 'Enabled'
            break
        }
    }

    return [PSCustomObject]@{
        Platform    = $osPlatform
        Domain      = $domain
        HasMX       = $true
        MXCount     = $mxRecords.Count
        PrimaryMX   = $primaryMx
        PrimaryMXIP = $primaryMxIp
        ReverseDNS  = $reverseDns
        Provider    = $provider
        SPF         = $spfStatus
        DMARC       = $dmarcStatus
        MTASTS      = $mtastsStatus
        Error       = $null
    }
}
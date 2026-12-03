function Get-NetworkConnection {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[^@\s]+@[^@\s]+\.[^@\s]+$')]
        [string]$Address
    )

    $normalized = $Address.Trim().ToLower()
    $domain     = ($normalized -split '@', 2)[1]

    $osPlatform = if ($null -ne $IsWindows -and $IsWindows) { 'Windows' }
    elseif ($null -ne $IsLinux -and $IsLinux) { 'Linux' }
    elseif ($null -ne $IsMacOS -and $IsMacOS) { 'macOS' }
    elseif ($env:OS -eq 'Windows_NT') { 'Windows' }
    else { 'Unknown' }

    $InvokeDigParser = {
        param ([string]$QueryName, [string]$RecordType, [string]$DnsServer = '')

        $digArgs = @('+short', '+time=3', '+tries=1')
        if (-not [string]::IsNullOrWhiteSpace($DnsServer)) {
            $digArgs += "@$DnsServer"
        }

        if ($RecordType -eq 'PTR') { $digArgs += @('-x', $QueryName) }
        else { $digArgs += @($RecordType, $QueryName) }

        $rawLines = & dig @digArgs 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $rawLines) { return @() }

        $parsed = @()
        foreach ($line in $rawLines) {
            $cleanLine = $line.Trim()
            if ([string]::IsNullOrWhiteSpace($cleanLine) -or $cleanLine -match '^;') { continue }

            switch ($RecordType) {
                'MX' {
                    if ($cleanLine -match '^(\d+)\s+(.+)$') {
                        $parsed += [PSCustomObject]@{ Type = 'MX'; Preference = [int]$Matches[1]; NameExchange = $Matches[2].Trim() }
                    }
                }
                'A' {
                    if ($cleanLine -match '^\d{1,3}(\.\d{1,3}){3}$') {
                        $parsed += [PSCustomObject]@{ Type = 'A'; IPAddress = $cleanLine }
                    }
                }
                'PTR' {
                    $parsed += [PSCustomObject]@{ Type = 'PTR'; NameHost = $cleanLine }
                }
                'TXT' {
                    $txtClean = ($cleanLine -replace '^"|"$', '' -replace '"\s+"', '').Trim()
                    $parsed += [PSCustomObject]@{ Type = 'TXT'; Text = $txtClean }
                }
            }
        }
        return $parsed
    }

    $InvokeDohQuery = {
        param ([string]$QueryName, [string]$RecordType)

        $dohName = if ($RecordType -eq 'PTR' -and $QueryName -match '^(\d+)\.(\d+)\.(\d+)\.(\d+)$') {
            "$($Matches[4]).$($Matches[3]).$($Matches[2]).$($Matches[1]).in-addr.arpa"
        }
        else {
            $QueryName
        }

        $dohUri  = "https://cloudflare-dns.com/dns-query?name=$([uri]::EscapeDataString($dohName))&type=$RecordType"
        $headers = @{ 'Accept' = 'application/dns-json' }

        try {
            $res = Invoke-RestMethod -Uri $dohUri -Headers $headers -TimeoutSec 8 -ErrorAction Stop
            if (-not $res.Answer) { return @() }

            $parsed = @()
            foreach ($ans in $res.Answer) {
                switch ($ans.type) {
                    15 {
                        if ($RecordType -eq 'MX' -and $ans.data -match '^(\d+)\s+(.+)$') {
                            $parsed += [PSCustomObject]@{ Type = 'MX'; Preference = [int]$Matches[1]; NameExchange = $Matches[2].Trim() }
                        }
                    }
                    1 {
                        if ($RecordType -eq 'A') {
                            $parsed += [PSCustomObject]@{ Type = 'A'; IPAddress = $ans.data.Trim() }
                        }
                    }
                    12 {
                        if ($RecordType -eq 'PTR') {
                            $parsed += [PSCustomObject]@{ Type = 'PTR'; NameHost = $ans.data.Trim() }
                        }
                    }
                    16 {
                        if ($RecordType -eq 'TXT') {
                            $txtClean = ($ans.data -replace '^"|"$', '' -replace '"\s+"', '').Trim()
                            $parsed += [PSCustomObject]@{ Type = 'TXT'; Text = $txtClean }
                        }
                    }
                }
            }
            return $parsed
        }
        catch {
            return @()
        }
    }

    $InvokeDnsQuery = {
        param ([string]$QueryName, [string]$RecordType)

        switch ($osPlatform) {
            'Windows' {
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

                $normalizedRecords = @()
                foreach ($r in ($raw | Where-Object { $_.QueryType -eq $RecordType })) {
                    switch ($RecordType) {
                        'MX'  { $normalizedRecords += [PSCustomObject]@{ Type = 'MX'; Preference = $r.Preference; NameExchange = $r.NameExchange } }
                        'A'   { $normalizedRecords += [PSCustomObject]@{ Type = 'A'; IPAddress = $r.IPAddress } }
                        'PTR' { $normalizedRecords += [PSCustomObject]@{ Type = 'PTR'; NameHost = $r.NameHost } }
                        'TXT' { $normalizedRecords += [PSCustomObject]@{ Type = 'TXT'; Text = ($r.Strings -join '').Trim() } }
                    }
                }
                return $normalizedRecords
            }
            'macOS' {
                $res = & $InvokeDigParser -QueryName $QueryName -RecordType $RecordType
                if ($res.Count -eq 0) { $res = & $InvokeDigParser -QueryName $QueryName -RecordType $RecordType -DnsServer '1.1.1.1' }
                if ($res.Count -eq 0) { $res = & $InvokeDohQuery -QueryName $QueryName -RecordType $RecordType }
                return $res
            }
            'Linux' {
                if (Get-Command -Name 'dig' -ErrorAction SilentlyContinue) {
                    $res = & $InvokeDigParser -QueryName $QueryName -RecordType $RecordType
                    if ($res.Count -eq 0) { $res = & $InvokeDigParser -QueryName $QueryName -RecordType $RecordType -DnsServer '1.1.1.1' }
                    if ($res.Count -gt 0) { return $res }
                }
                return (& $InvokeDohQuery -QueryName $QueryName -RecordType $RecordType)
            }
            default {
                return (& $InvokeDohQuery -QueryName $QueryName -RecordType $RecordType)
            }
        }
    }

    # 1. Kueri MX Record
    $mxRecords = @(& $InvokeDnsQuery -QueryName $domain -RecordType 'MX' | Sort-Object Preference)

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

    $primaryMx = $mxRecords[0].NameExchange.TrimEnd('.').ToLower()

    # 2. Sidik Jari Penyedia Mail Hosting berdasarkan Host MX
    $provider = switch -Wildcard ($primaryMx) {
        '*.google.com'              { 'Google Mail / Workspace'; break }
        '*.googlemail.com'          { 'Google Mail / Workspace'; break }
        '*.protection.outlook.com'  { 'Microsoft 365 (Exchange Online)'; break }
        '*.mail.eo.outlook.com'     { 'Microsoft 365 (Exchange Online)'; break }
        '*.zoho.com'                { 'Zoho Mail'; break }
        '*.zoho.eu'                 { 'Zoho Mail (EU)'; break }
        '*.zoho.in'                 { 'Zoho Mail (IN)'; break }
        '*.protonmail.ch'           { 'Proton Mail'; break }
        '*.mx.cloudflare.net'       { 'Cloudflare Email Routing'; break }
        '*.yahoodns.net'            { 'Yahoo Mail Infrastructure'; break }
        '*.icloud.com'              { 'Apple iCloud Mail'; break }
        '*.mimecast.com'            { 'Mimecast Secure Email Gateway'; break }
        '*.pphosted.com'            { 'Proofpoint Email Protection'; break }
        '*.barracudanetworks.com'   { 'Barracuda Email Security'; break }
        '*.secureserver.net'        { 'GoDaddy / Secureserver'; break }
        '*.yandex.net'              { 'Yandex 360 Mail'; break }
        '*.yandex.ru'               { 'Yandex 360 Mail'; break }
        default                     { 'Custom / Self-Hosted Mail Server' }
    }

    # 3. Resolusi IPv4 (A Record) & Reverse DNS (PTR) untuk Primary MX
    $primaryMxIp = $null
    $reverseDns  = $null

    $firstA = & $InvokeDnsQuery -QueryName $primaryMx -RecordType 'A' | Select-Object -First 1
    if ($firstA -and $firstA.IPAddress) {
        $primaryMxIp = $firstA.IPAddress
        $firstPtr    = & $InvokeDnsQuery -QueryName $primaryMxIp -RecordType 'PTR' | Select-Object -First 1
        if ($firstPtr -and $firstPtr.NameHost) {
            $reverseDns = $firstPtr.NameHost.TrimEnd('.').ToLower()
        }
    }

    # 4. Audit Keamanan Email: SPF
    $spfStatus = 'Missing'
    $rootTxt   = & $InvokeDnsQuery -QueryName $domain -RecordType 'TXT'
    foreach ($rec in $rootTxt) {
        if ($rec.Text -match '^v=spf1\b') {
            if ($rec.Text -match '-all\b') { $spfStatus = 'Present / -all' }
            elseif ($rec.Text -match '~all\b') { $spfStatus = 'Present / ~all' }
            elseif ($rec.Text -match '\?all\b') { $spfStatus = 'Present / ?all' }
            elseif ($rec.Text -match '\+all\b') { $spfStatus = 'Weak / +all' }
            elseif ($rec.Text -match '\bredirect=([^\s]+)') { $spfStatus = "Present / redirect ($($Matches[1]))" }
            else { $spfStatus = 'Present' }
            break
        }
    }

    # 5. Audit Keamanan Email: DMARC
    $dmarcStatus = 'Missing'
    $dmarcTxt    = & $InvokeDnsQuery -QueryName "_dmarc.$domain" -RecordType 'TXT'
    foreach ($rec in $dmarcTxt) {
        if ($rec.Text -match '^v=DMARC1\b') {
            if ($rec.Text -match '\bp=([a-zA-Z]+)') { $dmarcStatus = "p=$($Matches[1].ToLower())" }
            else { $dmarcStatus = 'Present' }
            break
        }
    }

    # 6. Audit Enkripsi Transport: MTA-STS
    $mtastsStatus = 'Not configured'
    $mtastsTxt    = & $InvokeDnsQuery -QueryName "_mta-sts.$domain" -RecordType 'TXT'
    foreach ($rec in $mtastsTxt) {
        if ($rec.Text -match '^v=STSv1\b') {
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
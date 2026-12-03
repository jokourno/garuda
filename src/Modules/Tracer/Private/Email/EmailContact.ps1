function Test-ValidEmailAddress {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Address,

        [hashtable]$PenStyle = @{}
    )

    $trimmed = $Address.Trim().ToLower()
    if ($trimmed -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
        Write-Host "[!] Format alamat email tidak valid: '$Address'" @PenStyle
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

    $normalized = $Address.Trim().ToLower()
    $parts      = $normalized -split '@', 2
    $localPart  = $parts[0]
    $domain     = $parts[1]

    # 1. Ekstraksi Username & Normalisasi Canonical Address
    $baseUser = ($localPart -split '\+', 2)[0]
    if ($domain -in @('gmail.com', 'googlemail.com')) {
        $cleanUser = $baseUser -replace '\.', ''
        $canonical = "$cleanUser@gmail.com"
    }
    else {
        $cleanUser = $baseUser
        $canonical = "$baseUser@$domain"
    }

    # 2. Klasifikasi Peran (Personal vs Role-Based)
    $rolePrefixes = @(
        'admin', 'administrator', 'info', 'support', 'help', 'sales',
        'marketing', 'hr', 'hrd', 'contact', 'billing', 'security',
        'abuse', 'postmaster', 'webmaster', 'noreply', 'no-reply', 'office', 'cs'
    )
    $accountRole = if ($cleanUser -in $rolePrefixes) { 'Role-Based' } else { 'Personal' }

    # 3. Klasifikasi Tipe Penyedia Layanan
    $disposableDomains = @(
        'mailinator.com', 'guerrillamail.com', 'tempmail.com', '10minutemail.com',
        'yopmail.com', 'trashmail.com', 'sharklasers.com', 'getnada.com', 'dispostable.com'
    )

    $providerType = switch -Wildcard ($domain) {
        { $_ -in @('gmail.com', 'googlemail.com') } { 'Public Webmail (Google)'; break }
        { $_ -in @('yahoo.com', 'yahoo.co.id', 'ymail.com') } { 'Public Webmail (Yahoo)'; break }
        { $_ -in @('outlook.com', 'hotmail.com', 'live.com', 'msn.com') } { 'Public Webmail (Microsoft)'; break }
        { $_ -in @('icloud.com', 'me.com', 'mac.com') } { 'Public Webmail (Apple)'; break }
        { $_ -in @('proton.me', 'protonmail.com', 'pm.me', 'tuta.io', 'tutanota.com') } { 'Privacy-Focused Email'; break }
        { $_ -in $disposableDomains } { 'Disposable / Burner Email'; break }
        default { 'Custom / Organizational Domain' }
    }

    # 4. Pengecekan Profil Publik Gravatar (SHA-256 Hash Lookup)
    $gravatarResult = [PSCustomObject]@{
        Found       = $false
        DisplayName = $null
        Username    = $null
        Location    = $null
        ProfileUrl  = $null
    }

    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($normalized))
        $emailHash = ([System.BitConverter]::ToString($hashBytes) -replace '-', '').ToLower()

        $gravUri      = "https://en.gravatar.com/$emailHash.json"
        $headers      = @{ 'User-Agent' = 'Garuda-OSINT/1.0' }
        $gravResponse = Invoke-RestMethod -Uri $gravUri -Method Get -Headers $headers -TimeoutSec 8 -ErrorAction Stop

        if ($gravResponse.entry -and $gravResponse.entry.Count -gt 0) {
            $entry = $gravResponse.entry[0]
            $gravatarResult.Found       = $true
            $gravatarResult.DisplayName = $entry.displayName
            $gravatarResult.Username    = $entry.preferredUsername
            $gravatarResult.Location    = $entry.currentLocation
            $gravatarResult.ProfileUrl  = $entry.profileUrl
        }
    }
    catch {}
    finally {
        $sha256.Dispose()
    }

    # 5. Pengecekan Kunci Publik OpenPGP (HKP Machine-Readable Lookup)
    $pgpResult = [PSCustomObject]@{
        Found   = $false
        UserId  = $null
        Created = $null
    }

    try {
        $encodedEmail = [System.Uri]::EscapeDataString($normalized)
        $pgpUri       = "https://keyserver.ubuntu.com/pks/lookup?op=index&options=mr&search=$encodedEmail"
        $pgpResponse  = Invoke-RestMethod -Uri $pgpUri -Method Get -TimeoutSec 8 -ErrorAction Stop

        if ($pgpResponse -is [string] -and $pgpResponse -match '(?m)^pub:') {
            $pgpResult.Found = $true
            $lines = $pgpResponse -split "`n"

            foreach ($line in $lines) {
                if ($line -match '^pub:[^:]*:[^:]*:[^:]*:(\d+):') {
                    try {
                        $epoch = [long]$Matches[1]
                        $pgpResult.Created = [DateTimeOffset]::FromUnixTimeSeconds($epoch).UtcDateTime.ToString('yyyy-MM-dd')
                    }
                    catch {}
                }
                elseif ($line -match '^uid:([^:]+):') {
                    $pgpResult.UserId = [System.Uri]::UnescapeDataString($Matches[1])
                    break
                }
            }
        }
    }
    catch {}

    return [PSCustomObject]@{
        Username     = $localPart
        Canonical    = $canonical
        AccountRole  = $accountRole
        ProviderType = $providerType
        Gravatar     = $gravatarResult
        PGP          = $pgpResult
    }
}
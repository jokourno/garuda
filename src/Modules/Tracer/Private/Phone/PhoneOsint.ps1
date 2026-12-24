function Get-PhoneOsintHints {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$E164,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Local
    )

    $sanitizePattern = '\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x1F\x7F-\x9F"]'
    $safeE164  = [regex]::Replace($E164, $sanitizePattern, '').Trim()
    $safeLocal = [regex]::Replace($Local, $sanitizePattern, '').Trim()

    $waNumber = $safeE164 -replace '\A\+', ''

    $variants = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($safeE164)) {
        $variants.Add("`"$safeE164`"")
    }
    if (-not [string]::IsNullOrWhiteSpace($waNumber) -and $waNumber -ne $safeE164 -and $waNumber -ne $safeLocal) {
        $variants.Add("`"$waNumber`"")
    }
    if (-not [string]::IsNullOrWhiteSpace($safeLocal) -and $safeLocal -ne $safeE164) {
        $variants.Add("`"$safeLocal`"")
    }

    if ($safeLocal -match '\A(0(?:21|22|24|31|61))(\d{6,8})\z') {
        $variants.Add("`"$($Matches[1])-$($Matches[2])`"")
    }
    elseif ($safeLocal -match '\A(08\d{2})(\d{4})(\d+)\z') {
        $variants.Add("`"$($Matches[1])-$($Matches[2])-$($Matches[3])`"")
        $variants.Add("`"$($Matches[1]) $($Matches[2]) $($Matches[3])`"")
    }
    elseif ($safeLocal -match '\A(0[2-79]\d{2})(\d{5,8})\z') {
        $variants.Add("`"$($Matches[1])-$($Matches[2])`"")
    }

    $uniqueVariants = @($variants | Select-Object -Unique)
    $baseDork       = if ($uniqueVariants.Count -gt 0) { $uniqueVariants -join ' OR ' } else { 'N/A' }
    $groupedDork    = if ($uniqueVariants.Count -gt 1) { "($baseDork)" } else { $baseDork }

    $whatsAppUrl = if ($waNumber -match '\A\d+\z') { "https://wa.me/$waNumber" } else { 'N/A (Requires valid numeric digits)' }
    $telegramUrl = if ($safeE164 -match '\A\+\d+\z') { "https://t.me/$safeE164" } else { 'N/A (Requires E.164 + prefix)' }
    $leakDork    = if ($uniqueVariants.Count -gt 0) { "$groupedDork (site:pastebin.com OR site:justpaste.it OR filetype:xlsx OR filetype:csv OR filetype:txt)" } else { 'N/A' }
    $socialDork  = if ($uniqueVariants.Count -gt 0) { "$groupedDork (site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:tiktok.com)" } else { 'N/A' }

    return [PSCustomObject]@{
        WhatsAppUrl = $whatsAppUrl
        TelegramUrl = $telegramUrl
        GoogleDork  = $baseDork
        LeakDork    = $leakDork
        SocialDork  = $socialDork
    }
}
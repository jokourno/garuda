function Get-PhoneOsintHints {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$E164,

        [Parameter(Mandatory = $true)]
        [string]$Local
    )

    $waNumber = $E164 -replace '^\+', ''

    # Kumpulkan variasi penulisan nomor yang umum terindeks di web & dokumen publik
    $variants = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($E164)) {
        $variants.Add("`"$E164`"")
    }
    if ($waNumber -ne $E164 -and $waNumber -ne $Local) {
        $variants.Add("`"$waNumber`"")
    }
    if ($Local -ne $E164) {
        $variants.Add("`"$Local`"")
    }

    # Variasi dengan tanda hubung & spasi (misal: 0812-3456-7890 dan 0812 3456 7890)
    if ($Local -match '^(0\d{3})(\d{4})(\d+)$') {
        $dashed = "$($Matches[1])-$($Matches[2])-$($Matches[3])"
        $spaced = "$($Matches[1]) $($Matches[2]) $($Matches[3])"
        $variants.Add("`"$dashed`"")
        $variants.Add("`"$spaced`"")
    }
    elseif ($Local -match '^(0\d{2,3})(\d{6,8})$') {
        $variants.Add("`"$($Matches[1])-$($Matches[2])`"")
    }

    $uniqueVariants = @($variants | Select-Object -Unique)
    $baseDork       = $uniqueVariants -join ' OR '
    $groupedDork    = if ($uniqueVariants.Count -gt 1) { "($baseDork)" } else { $baseDork }

    $telegramUrl = if ($E164 -match '^\+\d+$') { "https://t.me/$E164" } else { 'N/A (Requires E.164 + prefix)' }

    return [PSCustomObject]@{
        WhatsAppUrl = "https://wa.me/$waNumber"
        TelegramUrl = $telegramUrl
        GoogleDork  = $baseDork
        LeakDork    = "$groupedDork (site:pastebin.com OR site:justpaste.it OR filetype:xlsx OR filetype:csv OR filetype:txt)"
        SocialDork  = "$groupedDork (site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:tiktok.com)"
    }
}
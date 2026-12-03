function Resolve-PhoneMetadata {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Number
    )

    # Bersihkan karakter pemisah, spasi, dan karakter invisible (zero-width) hasil copy-paste
    $cleaned   = ($Number -replace '[\s\-\.\(\)\u200B-\u200D\uFEFF]', '').Trim()
    $e164      = $cleaned
    $local     = $cleaned
    $country   = 'Unknown'
    $operator  = 'Unknown'
    $lineType  = 'Unknown'
    $isValid   = $false
    $anomalies = [System.Collections.Generic.List[string]]::new()

    # Normalisasi awalan panggilan internasional 00 -> +
    if ($cleaned -match '^00([1-9]\d{6,14})$') {
        $cleaned = "+$($Matches[1])"
    }

    # Normalisasi salah ketik umum +6208... atau 6208... -> +628...
    if ($cleaned -match '^\+?620(8\d{7,11})$') {
        $cleaned = "+62$($Matches[1])"
        $anomalies.Add('Redundant leading zero after +62 country code (auto-normalized)')
    }

    # 1. Nomor Seluler Indonesia (08xx / +628xx / 628xx)
    if ($cleaned -match '^0(8\d{6,12})$') {
        $subNum   = $Matches[1]
        $e164     = "+62$subNum"
        $local    = $cleaned
        $country  = 'Indonesia (+62)'
        $lineType = 'Mobile / Cellular'
        $isValid  = ($local.Length -ge 10 -and $local.Length -le 13)
        if (-not $isValid) {
            $anomalies.Add("Non-standard mobile digit length ($($local.Length) digits; expected 10-13)")
        }
    }
    elseif ($cleaned -match '^\+?62(8\d{6,12})$') {
        $subNum   = $Matches[1]
        $e164     = "+62$subNum"
        $local    = "0$subNum"
        $country  = 'Indonesia (+62)'
        $lineType = 'Mobile / Cellular'
        $isValid  = ($local.Length -ge 10 -and $local.Length -le 13)
        if (-not $isValid) {
            $anomalies.Add("Non-standard mobile digit length ($($local.Length) digits; expected 10-13)")
        }
    }
    # 2. Layanan Bebas Pulsa / Shared Cost / Premium Indonesia (0800 / 0804 / 0809)
    elseif ($cleaned -match '^(?:\+?62|0)(800|804|809)(\d{5,9})$') {
        $svcCode  = $Matches[1]
        $subNum   = $Matches[2]
        $e164     = "+62$svcCode$subNum"
        $local    = "0$svcCode$subNum"
        $country  = 'Indonesia (+62)'
        $lineType = 'Toll-Free / Enterprise Service'
        $isValid  = $true
        $operator = switch ($svcCode) {
            '800' { 'Toll-Free Service (Bebas Pulsa)'; break }
            '804' { 'Shared Cost Enterprise Service'; break }
            '809' { 'Premium Rate / Legacy Dial-Up'; break }
        }
    }
    # 3. Telepon Kabel / PSTN Indonesia (Kode Area 02x - 09x)
    elseif ($cleaned -match '^(?:\+?62|0)([2-79]\d{1,2})(\d{5,8})$') {
        $areaCode = $Matches[1]
        $subNum   = $Matches[2]
        $e164     = "+62$areaCode$subNum"
        $local    = "0$areaCode$subNum"
        $country  = 'Indonesia (+62)'
        $lineType = 'Fixed-Line / PSTN'
        $isValid  = ($local.Length -ge 9 -and $local.Length -le 12)

        $operator = switch -Regex ("0$areaCode") {
            '^021$'         { 'PSTN Jabodetabek'; break }
            '^022$'         { 'PSTN Bandung'; break }
            '^024$'         { 'PSTN Semarang'; break }
            '^0251$'        { 'PSTN Bogor'; break }
            '^0254$'        { 'PSTN Serang / Cilegon'; break }
            '^0271$'        { 'PSTN Surakarta (Solo)'; break }
            '^0274$'        { 'PSTN Yogyakarta'; break }
            '^031$'         { 'PSTN Surabaya'; break }
            '^0341$'        { 'PSTN Malang'; break }
            '^0361$'        { 'PSTN Denpasar'; break }
            '^0411$'        { 'PSTN Makassar'; break }
            '^0511$'        { 'PSTN Banjarmasin'; break }
            '^0541$'        { 'PSTN Samarinda'; break }
            '^0542$'        { 'PSTN Balikpapan'; break }
            '^061$'         { 'PSTN Medan'; break }
            '^0711$'        { 'PSTN Palembang'; break }
            '^0721$'        { 'PSTN Bandar Lampung'; break }
            '^0751$'        { 'PSTN Padang'; break }
            '^0761$'        { 'PSTN Pekanbaru'; break }
            '^0778$'        { 'PSTN Batam'; break }
            '^0911$'        { 'PSTN Ambon'; break }
            '^0967$'        { 'PSTN Jayapura'; break }
            default         { "PSTN Regional (0$areaCode)" }
        }
    }
    # 4. Call Center Resmi / Shortcode Perbankan & Layanan Publik Indonesia
    elseif ($cleaned -match '^(1500\d{3}|140\d{2}|11[02389])$') {
        $e164     = $cleaned
        $local    = $cleaned
        $country  = 'Indonesia (+62)'
        $operator = if ($cleaned.Length -eq 3) { 'Public Emergency Shortcode' } else { 'Official Call Center / Enterprise Shortcode' }
        $lineType = 'Shortcode / Call Center'
        $isValid  = $true
    }
    # 5. Nomor Internasional (Format E.164 +<CountryCode><SubscriberNumber>)
    elseif ($cleaned -match '^\+([1-9]\d{6,14})$') {
        $digits   = $Matches[1]
        $e164     = $cleaned
        $local    = $cleaned
        $lineType = 'International (E.164)'
        $isValid  = ($digits.Length -ge 7 -and $digits.Length -le 15)

        $ccMap = [ordered]@{
            '673' = 'Brunei (+673)'
            '670' = 'Timor-Leste (+670)'
            '855' = 'Cambodia (+855)'
            '856' = 'Laos (+856)'
            '852' = 'Hong Kong (+852)'
            '886' = 'Taiwan (+886)'
            '971' = 'United Arab Emirates (+971)'
            '966' = 'Saudi Arabia (+966)'
            '60'  = 'Malaysia (+60)'
            '65'  = 'Singapore (+65)'
            '66'  = 'Thailand (+66)'
            '63'  = 'Philippines (+63)'
            '84'  = 'Vietnam (+84)'
            '95'  = 'Myanmar (+95)'
            '61'  = 'Australia (+61)'
            '64'  = 'New Zealand (+64)'
            '81'  = 'Japan (+81)'
            '82'  = 'South Korea (+82)'
            '86'  = 'China (+86)'
            '91'  = 'India (+91)'
            '44'  = 'United Kingdom (+44)'
            '49'  = 'Germany (+49)'
            '33'  = 'France (+33)'
            '31'  = 'Netherlands (+31)'
            '7'   = 'Russia / Kazakhstan (+7)'
            '1'   = 'US / Canada (+1)'
        }

        $matchedCc = $null
        foreach ($prefixKey in $ccMap.Keys) {
            if ($digits.StartsWith($prefixKey)) {
                $country   = $ccMap[$prefixKey]
                $matchedCc = $prefixKey
                break
            }
        }

        if (-not $matchedCc) {
            $fallbackCc = $digits.Substring(0, [Math]::Min(3, $digits.Length))
            $country    = "International (+$fallbackCc)"
        }
    }
    else {
        $anomalies.Add('Unrecognized numbering plan or invalid characters')
    }

    # Pemetaan prefix operator seluler Indonesia (berdasarkan format lokal 08xx)
    if ($local -match '^(08\d{2})') {
        $prefix = $Matches[1]
        $operator = switch -Regex ($prefix) {
            '^08(11|12|13|21|22|23|51|52|53)' { 'Telkomsel'; break }
            '^08(14|15|16|55|56|57|58)'       { 'Indosat Ooredoo Hutchison'; break }
            '^08(17|18|19|59|77|78)'          { 'XL Axiata'; break }
            '^08(31|32|33|38)'                { 'AXIS (XL Axiata)'; break }
            '^08(95|96|97|98|99)'             { 'Tri (Indosat)'; break }
            '^08(81|82|83|84|85|86|87|88|89)' { 'Smartfren'; break }
            '^0828'                           { 'Sampoerna Telekom (Net1 / Ceria)'; break }
            default                           { 'Other / Virtual Operator' }
        }
    }

    # Heuristik pola angka sintetis / fiktif pada bagian subscriber
    $numericOnly = $e164 -replace '\D', ''
    if ($numericOnly -match '(\d)\1{5,}') {
        $anomalies.Add('Excessive repeated digits detected (synthetic/vanity pattern)')
    }
    if ($numericOnly -match '(0123456|1234567|2345678|3456789|9876543|8765432|7654321|6543210)') {
        $anomalies.Add('Sequential digit pattern detected (test/placeholder pattern)')
    }
    if ($e164 -match '^\+1\d{3}55501\d{2}$') {
        $anomalies.Add('North American fictional/reserved range (555-0100 to 555-0199)')
    }

    return [PSCustomObject]@{
        RawInput  = $Number
        E164      = $e164
        Local     = $local
        Country   = $country
        Operator  = $operator
        LineType  = $lineType
        IsValid   = $isValid
        Anomalies = @($anomalies)
    }
}
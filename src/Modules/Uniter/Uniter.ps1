function uniter {
    $developed  = @('CAN','USA','AUT','BEL','DNK','FIN','FRA','DEU','IRL','ISR','ITA','NLD','NOR','PRT','ESP','SWE','CHE','GBR','AUS','HKG','JPN','NZL','SGP')
    $emerging   = @('BRA','CHL','COL','MEX','PER','CZE','EGY','GRC','HUN','KWT','POL','QAT','SAU','ZAF','TUR','ARE','CHN','IND','IDN','KOR','MYS','PHL','TWN','THA')
    $frontier   = @('BHR','BEN','BFA','HRV','GNB','ISL','CIV','JOR','KAZ','KEN','MLI','MUS','MAR','NER','OMN','SEN','SRB','TGO','TUN','BGD','PAK','LKA','VNM','EST','LVA','LTU','ROU','SVN')
    $standalone = @('ARG','JAM','PAN','TTO','BIH','BGR','LBN','MLT','NGA','PSE','UKR','ZWE')

    $validCountries = (Invoke-RestMethod "https://api.worldbank.org/v2/country?format=json&per_page=350")[1] |
        Where-Object { $_.region.id -ne "NA" } |
        ForEach-Object { $_.id }

    $data = (Invoke-RestMethod "https://api.worldbank.org/v2/country/all/indicator/CM.MKT.LCAP.CD?format=json&mrnev=1&per_page=350")[1]

    $parsed = $data |
        Where-Object { $_.countryiso3code -in $validCountries -and $null -ne $_.value } |
        ForEach-Object {
            $iso = $_.countryiso3code
            $class = switch ($iso) {
                { $_ -in $developed }  { "Developed"; break }
                { $_ -in $emerging }   { "Emerging"; break }
                { $_ -in $frontier }   { "Frontier"; break }
                { $_ -in $standalone } { "Standalone"; break }
                default                { "Offshore" }
            }
            $order = switch ($class) {
                "Developed"  { 1 }
                "Emerging"   { 2 }
                "Frontier"   { 3 }
                "Standalone" { 4 }
                "Offshore"   { 5 }
            }
            [PSCustomObject]@{
                Order        = $order
                Class        = $class
                ISO3         = $iso
                Country      = $_.country.value
                Year         = $_.date
                RawCap       = [double]$_.value
                MarketCapUSD = "{0:N0}" -f [double]$_.value
            }
        } | Sort-Object Order, @{Expression = "RawCap"; Descending = $true}

    # Ringkasan total per klasifikasi
    $parsed | Group-Object Class |
        Select-Object @{N='Class';E={$_.Name}},
                      @{N='Markets';E={$_.Count}},
                      @{N='TotalMarketCapUSD';E={"{0:N0}" -f ($_.Group | Measure-Object RawCap -Sum).Sum}} |
        Format-Table -AutoSize

    # Tabel terpisah untuk masing-masing klasifikasi
    $parsed | Format-Table -GroupBy Class ISO3, Country, Year, MarketCapUSD -AutoSize
}
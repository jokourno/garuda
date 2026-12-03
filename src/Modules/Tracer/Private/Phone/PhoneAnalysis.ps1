function Get-PhoneRiskAssessment {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [psobject]$Meta
    )

    $isHighRiskAsean = ($Meta.Country -match 'Cambodia|Philippines|Myanmar|Laos')
    $isOtherAsean    = ($Meta.Country -match 'Malaysia|Singapore|Thailand|Vietnam|Brunei|Timor-Leste')
    $isMobileId      = ($Meta.Country -eq 'Indonesia (+62)' -and $Meta.LineType -eq 'Mobile / Cellular')
    $hasAnomalies    = ($Meta.Anomalies -and $Meta.Anomalies.Count -gt 0)

    $riskLevel = if ((-not $Meta.IsValid) -or $isHighRiskAsean) {
        'sedang-tinggi'
    }
    elseif ($hasAnomalies -or $isOtherAsean) {
        'sedang'
    }
    else {
        'rendah'
    }

    if ($Meta.IsValid -and -not $hasAnomalies -and -not $isHighRiskAsean -and -not $isOtherAsean) {
        $contextAdvice = if ($isMobileId) {
            "namun karena merupakan nomor seluler publik/prabayar, tetap lakukan verifikasi melalui kanal resmi (out-of-band) apabila nomor ini digunakan untuk menghubungi pihak internal dengan mengatasnamakan institusi atau layanan perbankan."
        }
        elseif ($Meta.LineType -eq 'International (E.164)') {
            "namun karena berasal dari kode negara internasional ($($Meta.Country)), pastikan terdapat konteks komunikasi atau hubungan bisnis lintas negara yang sah sebelum menindaklanjuti interaksi."
        }
        else {
            "dan struktur penomorannya sesuai dengan kanal layanan atau wilayah geografis yang teridentifikasi."
        }

        $conclusion = "Nomor telepon $($Meta.E164) ($($Meta.Country) - $($Meta.Operator), tipe $($Meta.LineType)) memiliki format valid dengan profil anomali struktural $riskLevel, $contextAdvice"
    }
    else {
        $reasons = [System.Collections.Generic.List[string]]::new()
        if (-not $Meta.IsValid) {
            $reasons.Add('format atau panjang digitnya tidak sesuai dengan standar rencana penomoran resmi')
        }
        if ($hasAnomalies) {
            $reasons.Add("terdeteksi anomali pola ($($Meta.Anomalies -join '; '))")
        }
        if ($isHighRiskAsean -or $isOtherAsean) {
            $reasons.Add("berasal dari nomor regional $($Meta.Country) yang kerap muncul dalam skenario smishing atau rekayasa sosial lintas negara")
        }

        $reasonText = $reasons -join ' serta '
        $conclusion = "Nomor telepon $($Meta.E164) ($($Meta.Country) - $($Meta.Operator), tipe $($Meta.LineType)) berada pada tingkat kewaspadaan $riskLevel karena $reasonText, sehingga disarankan memverifikasi keabsahan pengirim melalui kanal komunikasi resmi dan memanfaatkan pivot OSINT di atas sebelum memercayai klaim identitasnya."
    }

    $recommendations = [System.Collections.Generic.List[string]]::new()
    if (-not $Meta.IsValid) {
        $recommendations.Add('- Periksa ulang digit nomor atau log gateway telekomunikasi; panjang nomor tidak standar dapat mengindikasikan Caller ID spoofing.')
    }
    if ($isMobileId) {
        $recommendations.Add('- Jika pengirim mengatasnamakan bank, instansi pemerintah, atau layanan pelanggan, verifikasi langsung ke nomor call center resmi (1500xxx/140xx) sebelum menindaklanjuti permintaan.')
    }
    if ($isHighRiskAsean -or $isOtherAsean) {
        $recommendations.Add('- Terapkan penyaringan atau pemblokiran panggilan dan pesan internasional yang tidak memiliki konteks bisnis sah untuk mencegah smishing/vishing.')
    }
    if ($hasAnomalies) {
        $recommendations.Add('- Perhatikan indikator pola nomor sintetis/fiktif saat melakukan triase tiket insiden atau korelasi log.')
    }

    return [PSCustomObject]@{
        RiskLevel       = $riskLevel
        Conclusion      = $conclusion
        Recommendations = @($recommendations)
    }
}
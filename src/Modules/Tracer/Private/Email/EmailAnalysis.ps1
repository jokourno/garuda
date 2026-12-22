function Get-EmailRiskAssessment {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)][string]$CleanEmail,
        [Parameter(Mandatory = $true)][psobject]$Contact,
        [Parameter(Mandatory = $true)][psobject]$Network,
        [Parameter(Mandatory = $true)][psobject]$IntelX,
        [Parameter(Mandatory = $true)][psobject]$Cavalier,
        [Parameter(Mandatory = $true)][psobject]$Xposed
    )

    $isDisposable  = ($Contact.ProviderType -eq 'Disposable / Burner Email')
    $isRoleBased   = ($Contact.AccountRole -eq 'Role-Based')
    $isCompromised = ($Cavalier.Status -eq 'Compromised')
    $isIntelxHit   = ($IntelX.Status -eq 'Exposed')
    $isBreached    = ($Xposed.Status -eq 'Exposed')
    $hasThreatHit  = ($isCompromised -or $isIntelxHit -or $isBreached)
    $weakDnsAuth   = ($Network.HasMX -and ($Network.SPF -notmatch '-all|redirect' -or $Network.DMARC -notin @('p=quarantine', 'p=reject')))

    $osintFootprint = [System.Collections.Generic.List[string]]::new()
    if ($Contact.Gravatar.Found) { $osintFootprint.Add('profil publik Gravatar') }
    if ($Contact.PGP.Found)      { $osintFootprint.Add('kunci publik OpenPGP') }
    $osintText = if ($osintFootprint.Count -gt 0) {
        "dengan jejak identitas publik berupa $($osintFootprint -join ' dan ') "
    }
    else { "" }

    $infraDesc = if (-not $Network.HasMX) {
        "pada domain $($Network.Domain) yang tidak memiliki catatan MX aktif (tidak dapat menerima email)"
    }
    else {
        "yang dilayani oleh $($Network.Provider) ($($Network.Domain))"
    }

    $unavailableSources = [System.Collections.Generic.List[string]]::new()
    if ($IntelX.Status -in @('Skipped', 'Error')) { $unavailableSources.Add('Intelligence X') }
    if ($Cavalier.Status -eq 'Error')             { $unavailableSources.Add('Hudson Rock Cavalier') }
    if ($Xposed.Status -eq 'Error')               { $unavailableSources.Add('XposedOrNot') }

    $allSourcesUnavailable = ($unavailableSources.Count -eq 3)

    $riskLevel = if ($isCompromised -and ($isBreached -or $isIntelxHit)) { 'kritis' }
    elseif ($isCompromised -or ($isBreached -and $Xposed.Count -ge 3 -and $isIntelxHit) -or ($isRoleBased -and $hasThreatHit)) { 'tinggi' }
    elseif ($hasThreatHit -or $isDisposable -or (-not $Network.HasMX)) { 'sedang' }
    elseif ($allSourcesUnavailable) { 'tidak diketahui' }
    else { 'rendah' }

    if (-not $hasThreatHit -and -not $isDisposable -and $Network.HasMX) {
        if ($allSourcesUnavailable) {
            $conclusionParagraph = "Alamat email $CleanEmail ($($Contact.AccountRole) - $($Contact.ProviderType)) ${infraDesc} ${osintText}berada pada status risiko tidak diketahui karena seluruh sumber intelijen ancaman ($($unavailableSources -join ', ')) tidak tersedia atau dilewati saat pemeriksaan berlangsung, sehingga disarankan mengulangi pemindaian setelah konektivitas dan konfigurasi API tersedia."
        }
        else {
            $dnsCaveat = if ($weakDnsAuth) {
                ", namun karena konfigurasi autentikasi domain (SPF: $($Network.SPF), DMARC: $($Network.DMARC)) belum optimal terhadap pemalsuan pengirim, disarankan tetap memverifikasi keaslian header pesan apabila alamat ini menjadi pengirim komunikasi sensitif."
            }
            else {
                " serta didukung konfigurasi autentikasi domain yang memadai (SPF: $($Network.SPF), DMARC: $($Network.DMARC)), sehingga akun ini terpantau aman dan tidak memerlukan tindakan pembatasan akses maupun pemblokiran."
            }

            $coverageNote = if ($unavailableSources.Count -gt 0) {
                " (catatan: pemeriksaan pada $($unavailableSources -join ', ') tidak tersedia/dilewati)"
            }
            else { "" }

            $conclusionParagraph = "Alamat email $CleanEmail ($($Contact.AccountRole) - $($Contact.ProviderType)) ${infraDesc} ${osintText}terpantau bersih dengan 0 temuan eksposur pada sumber intelijen ancaman yang diperiksa${coverageNote}${dnsCaveat}"
        }
    }
    else {
        $findingClauses = [System.Collections.Generic.List[string]]::new()

        if ($isCompromised) {
            $stealerSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($finding in @($Cavalier.Findings)) {
                $family = if ($finding.stealer_family) {
                    [string]$finding.stealer_family
                }
                elseif ($finding.malware_path) {
                    [string]$finding.malware_path
                }
                else {
                    'infostealer tidak spesifik'
                }
                [void]$stealerSet.Add($family)
            }
            $stealerList = $stealerSet -join ', '
            $findingClauses.Add("terdeteksi dalam $($Cavalier.Count) log infeksi malware infostealer ($stealerList) pada Hudson Rock Cavalier")
        }

        if ($isBreached) {
            $breachItems    = @($Xposed.Findings)
            $sampleBreaches = (@($breachItems | Select-Object -First 4) -join ', ')
            if ($breachItems.Count -gt 4) {
                $sampleBreaches = "$sampleBreaches, dan $($breachItems.Count - 4) lainnya"
            }
            $findingClauses.Add("terpapar pada $($Xposed.Count) kebocoran data pihak ketiga di XposedOrNot ($sampleBreaches)")
        }

        if ($isIntelxHit) {
            $findingClauses.Add("ditemukan dalam $($IntelX.Count) arsip kebocoran publik di Intelligence X")
        }

        if ($isDisposable) {
            $findingClauses.Add("menggunakan layanan email sekali pakai (disposable/burner)")
        }

        if (-not $Network.HasMX) {
            $findingClauses.Add("domain tujuan tidak memiliki MX record aktif")
        }

        $findingsText = if ($findingClauses.Count -eq 1) { $findingClauses[0] }
        elseif ($findingClauses.Count -eq 2) { "$($findingClauses[0]) serta $($findingClauses[1])" }
        else {
            $leading = ($findingClauses[0..($findingClauses.Count - 2)] -join ', ')
            "$leading, serta $($findingClauses[-1])"
        }

        $mitigationText = if ($isCompromised) {
            "sehingga karena kredensial dan token sesi berisiko tinggi telah dicuri langsung dari perangkat terinfeksi, mitigasi prioritas yang disarankan adalah segera melakukan reset kata sandi menyeluruh, mencabut seluruh sesi aktif (revoke session/cookies), mengaktifkan MFA, serta melakukan pemindaian malware pada perangkat terkait."
        }
        elseif ($isDisposable -or (-not $Network.HasMX)) {
            "sehingga karena memiliki karakteristik akun sementara atau domain tidak valid untuk korespondensi sah, mitigasi yang disarankan adalah menolak atau mengkarantina pendaftaran/transaksi dari alamat ini pada gerbang aplikasi maupun filter keamanan email."
        }
        elseif ($isRoleBased -and $hasThreatHit) {
            "sehingga karena akun berbasis peran (role-based) memiliki paparan kebocoran data yang berisiko dimanfaatkan untuk Business Email Compromise (BEC) atau spear-phishing, mitigasi yang disarankan adalah memaksa rotasi kredensial, memperketat kontrol akses berbasis MFA, serta mengaudit log autentikasi dan aturan forwarding kotak masuk."
        }
        else {
            "sehingga karena kredensial terkait telah terpapar dalam kebocoran data publik, mitigasi yang disarankan adalah memastikan penggunaan kata sandi unik (mencegah credential stuffing), mengaktifkan autentikasi dua faktor (2FA), serta meningkatkan pemantauan terhadap aktivitas login mencurigakan maupun upaya phishing."
        }

        $conclusionParagraph = "Alamat email $CleanEmail ($($Contact.AccountRole) - $($Contact.ProviderType)) ${infraDesc} ${osintText}berada pada tingkat risiko $riskLevel karena $findingsText, $mitigationText"
    }

    $recommendations = [System.Collections.Generic.List[string]]::new()

    if ($Contact.ProviderType -like 'Public Webmail*' -or $Contact.ProviderType -eq 'Disposable / Burner Email') {
        $recommendations.Add('- Migrasikan akun aset ke domain resmi organisasi agar berada di bawah kendali keamanan terpusat.')
    }
    if ($Contact.Gravatar.Found) {
        $recommendations.Add('- Nonaktifkan atau batasi profil publik Gravatar pada email aset untuk memperkecil jejak OSINT.')
    }
    if ($Contact.PGP.Found) {
        $recommendations.Add('- Audit masa berlaku dan status pencabutan (revocation) kunci publik PGP secara berkala.')
    }

    if (-not $Network.HasMX) {
        $recommendations.Add('- Perbaiki konfigurasi DNS MX atau ganti domain aset jika alamat ini masih dibutuhkan untuk komunikasi masuk.')
    }
    elseif ($Contact.ProviderType -eq 'Custom / Organizational Domain') {
        if ($Network.Provider -eq 'Custom / Self-Hosted Mail Server') {
            $recommendations.Add('- Pastikan server email dikelola dengan kontrol anti-spam, enkripsi TLS, dan pemantauan keamanan yang memadai.')
        }
        if ($Network.PrimaryMXIP -and -not $Network.ReverseDNS) {
            $recommendations.Add('- Selaraskan konfigurasi PTR (Reverse DNS) pada server pengirim untuk mencegah penolakan email (bounce) oleh penerima eksternal.')
        }
        if ($Network.SPF -notmatch '-all|redirect') {
            $recommendations.Add('- Perketat kebijakan SPF domain menjadi hardfail (-all) untuk mencegah pengiriman email tidak sah atas nama domain aset.')
        }
        if ($Network.DMARC -notin @('p=quarantine', 'p=reject')) {
            $recommendations.Add('- Terapkan kebijakan DMARC minimal p=quarantine atau p=reject guna melindungi domain aset dari penyalahgunaan spoofing.')
        }
        if ($Network.MTASTS -ne 'Enabled') {
            $recommendations.Add('- Pertimbangkan penerapan MTA-STS untuk memaksa enkripsi TLS pada jalur pengiriman email masuk (opsional sesuai kebijakan keamanan).')
        }
    }

    if ($IntelX.Status -eq 'Exposed' -and $IntelX.Count -gt 0) {
        $recommendations.Add('- Audit eksposur data terkait, perketat filter spear-phishing, atau pertimbangkan penggantian alamat email aset jika tergolong sensitif.')
    }
    if ($Cavalier.Status -eq 'Compromised' -and $Cavalier.Count -gt 0) {
        $recommendations.Add('- Lakukan reset kata sandi, cabut seluruh sesi aktif (revoke tokens), dan bersihkan perangkat endpoint terkait secara menyeluruh.')
    }
    if ($Xposed.Status -eq 'Exposed' -and $Xposed.Count -gt 0) {
        $recommendations.Add('- Aktifkan MFA untuk mencegah credential stuffing dan lepas akun dari layanan pihak ketiga yang tidak relevan.')
    }

    return [PSCustomObject]@{
        RiskLevel       = $riskLevel
        Conclusion      = $conclusionParagraph
        Recommendations = $recommendations
    }
}
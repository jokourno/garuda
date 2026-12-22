function Test-SafePublicUri {
    [CmdletBinding()]
    param (
        [System.Uri]$Uri
    )

    if ($null -eq $Uri -or -not $Uri.IsAbsoluteUri) {
        return [PSCustomObject]@{ Safe = $false; Reason = "Invalid URI format" }
    }
    if ($Uri.Scheme -notin 'http', 'https') {
        return [PSCustomObject]@{ Safe = $false; Reason = "Skema '$($Uri.Scheme)' not allowed (only http/https)" }
    }
    if ([string]::IsNullOrWhiteSpace($Uri.DnsSafeHost)) {
        return [PSCustomObject]@{ Safe = $false; Reason = "Empty host" }
    }

    try {
        $ips = [System.Net.Dns]::GetHostAddresses($Uri.DnsSafeHost)
        if (-not $ips -or $ips.Count -eq 0) {
            return [PSCustomObject]@{ Safe = $false; Reason = "DNS does not produce an IP address" }
        }

        foreach ($rawIp in $ips) {
            $ip = if ($rawIp.IsIPv4MappedToIPv6) { $rawIp.MapToIPv4() } else { $rawIp }

            if ([System.Net.IPAddress]::IsLoopback($ip)) {
                return [PSCustomObject]@{ Safe = $false; Reason = "Directing to Loopback ($ip) - possible DNS sinkhole/local" }
            }

            $bytes = $ip.GetAddressBytes()
            if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                if ($bytes[0] -eq 0) {
                    return [PSCustomObject]@{ Safe = $false; Reason = "Leading to 0.0.0.0/8 ($ip) - domain blocked/DNS sinkhole" }
                }
                if ($bytes[0] -in 10, 127) {
                    return [PSCustomObject]@{ Safe = $false; Reason = "Points to a Private/Loopback IP ($ip)" }
                }
                if ($bytes[0] -eq 100 -and $bytes[1] -ge 64 -and $bytes[1] -le 127) {
                    return [PSCustomObject]@{ Safe = $false; Reason = "Pointing to a CGNAT/Shared IP ($ip)" }
                }
                if ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) {
                    return [PSCustomObject]@{ Safe = $false; Reason = "Pointing to a Private IP ($ip)" }
                }
                if ($bytes[0] -eq 192 -and $bytes[1] -eq 168) {
                    return [PSCustomObject]@{ Safe = $false; Reason = "Pointing to a Private IP ($ip)" }
                }
                if ($bytes[0] -eq 169 -and $bytes[1] -eq 254) {
                    return [PSCustomObject]@{ Safe = $false; Reason = "Pointing to Link-Local/Metadata ($ip)" }
                }
                if ($bytes[0] -ge 224) {
                    return [PSCustomObject]@{ Safe = $false; Reason = "Directing to Multicast/Reserved IP ($ip)" }
                }
            }
            elseif ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
                $isIpv4Compat = ($bytes[0..11] | Where-Object { $_ -ne 0 }).Count -eq 0
                $isNat64      = ($bytes[0] -eq 0x00 -and $bytes[1] -eq 0x64 -and $bytes[2] -eq 0xFF -and $bytes[3] -eq 0x9B)
                $isDocV6      = ($bytes[0] -eq 0x20 -and $bytes[1] -eq 0x01 -and $bytes[2] -eq 0x0D -and $bytes[3] -eq 0xB8)
                $isDiscardV6  = ($bytes[0] -eq 0x01 -and $bytes[1] -eq 0x00 -and (($bytes[2..7] | Where-Object { $_ -ne 0 }).Count -eq 0))

                if ($ip.Equals([System.Net.IPAddress]::IPv6None) -or $ip.ScopeId -ne 0 -or
                    $ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal -or $ip.IsIPv6Multicast -or
                    (($bytes[0] -band 0xFE) -eq 0xFC) -or $isIpv4Compat -or $isNat64 -or $isDocV6 -or $isDiscardV6) {
                    return [PSCustomObject]@{ Safe = $false; Reason = "Points to a Local/Reserved IPv6 Address ($ip)" }
                }
            }
        }
        return [PSCustomObject]@{ Safe = $true; Reason = "OK" }
    }
    catch {
        $dnsErr = Get-UrlRootErrorMessage -Exception $_.Exception
        return [PSCustomObject]@{ Safe = $false; Reason = "DNS resolution failure / Domain inactive ($dnsErr)" }
    }
}

function Read-SafeHttpResponseString {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [System.Net.Http.HttpResponseMessage]$Response,

        [Parameter(Mandatory = $true)]
        [int]$MaxBytes
    )

    $stream = $Response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
    try {
        $ms = [System.IO.MemoryStream]::new()
        try {
            $buffer    = New-Object byte[] 8192
            $totalRead = 0
            while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $totalRead += $read
                if ($totalRead -gt $MaxBytes) {
                    throw "The response size exceeds the safe limit ($([math]::Round($MaxBytes / 1MB, 1)) MB)."
                }
                $ms.Write($buffer, 0, $read)
            }

            $encoding = [System.Text.Encoding]::UTF8
            $charset  = $null
            if ($Response.Content.Headers.ContentType) {
                $charset = $Response.Content.Headers.ContentType.CharSet
            }
            if (-not [string]::IsNullOrWhiteSpace($charset)) {
                try { $encoding = [System.Text.Encoding]::GetEncoding($charset.Trim('"')) } catch {}
            }
            return $encoding.GetString($ms.ToArray())
        }
        finally {
            $ms.Dispose()
        }
    }
    finally {
        $stream.Dispose()
    }
}

function New-UrlHttpClient {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [int]$MaxResponseBytes
    )

    Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue

    $handler = [System.Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect      = $false
    $handler.UseCookies             = $false
    $handler.UseDefaultCredentials  = $false
    $handler.AutomaticDecompression = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate

    $validatorProp = [System.Net.Http.HttpClientHandler].GetProperty('DangerousAcceptAnyServerCertificateValidator')
    if ($null -ne $validatorProp) {
        $handler.ServerCertificateCustomValidationCallback = $validatorProp.GetValue($null)
    }

    $client = [System.Net.Http.HttpClient]::new($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(10)
    $client.MaxResponseContentBufferSize = $MaxResponseBytes
    $client.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
    $client.DefaultRequestHeaders.Accept.ParseAdd("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
    $client.DefaultRequestHeaders.AcceptLanguage.ParseAdd("en-US,en;q=0.9,id;q=0.8")

    return @{
        Handler = $handler
        Client  = $client
    }
}

function Invoke-UrlTlsInspection {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [System.Uri]$Uri,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[PSCustomObject]]$DetectedItems,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]]$SeenUrls,

        [hashtable]$PenStyle = @{}
    )

    $tlsPort   = if ($Uri.Port -gt 0) { $Uri.Port } else { 443 }
    $tcpClient = [System.Net.Sockets.TcpClient]::new()

    try {
        $connTask = $tcpClient.ConnectAsync($Uri.DnsSafeHost, $tlsPort)
        if ($connTask.Wait(3500) -and $tcpClient.Connected) {
            $netStream = $tcpClient.GetStream()
            $netStream.ReadTimeout  = 3500
            $netStream.WriteTimeout = 3500

            $tlsRecord = @{
                HasCert      = $false
                Subject      = ""
                PolicyErrors = "None"
                IsSelfSigned = $false
            }

            $certCallback = [System.Net.Security.RemoteCertificateValidationCallback]{
                param($sender, $cert, $chain, $sslPolicyErrors)
                if ($null -ne $cert) {
                    $x509 = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($cert)
                    $tlsRecord.HasCert      = $true
                    $tlsRecord.Subject      = $x509.Subject
                    $tlsRecord.PolicyErrors = $sslPolicyErrors.ToString()
                    $tlsRecord.IsSelfSigned = [string]::Equals($x509.Subject, $x509.Issuer, [System.StringComparison]::OrdinalIgnoreCase)
                    $x509.Dispose()
                }
                return $true
            }

            $sslStream = [System.Net.Security.SslStream]::new($netStream, $false, $certCallback)
            try {
                $sslStream.AuthenticateAsClient($Uri.DnsSafeHost)
                if ($tlsRecord.HasCert -and ($tlsRecord.IsSelfSigned -or $tlsRecord.PolicyErrors -ne 'None')) {
                    $certNote  = if ($tlsRecord.IsSelfSigned) { "Self-Signed" } else { $tlsRecord.PolicyErrors }
                    $cleanSubj = ConvertTo-UrlSanitizedText $tlsRecord.Subject
                    $cleanHost = ConvertTo-UrlSanitizedText $Uri.Host
                    Write-Host "    [!] TLS Certificate Warning ($cleanHost): $certNote [$cleanSubj]" @PenStyle
                    if ($SeenUrls.Add("TLS|$cleanHost|$certNote")) {
                        $DetectedItems.Add([PSCustomObject]@{
                            Layer       = 'TLS'
                            Type        = 'CertWarning'
                            Initiator   = $cleanHost
                            DetectedUrl = "$certNote ($cleanSubj)"
                        })
                    }
                }
            }
            catch {}
            finally {
                $sslStream.Dispose()
            }
        }
    }
    catch {}
    finally {
        $tcpClient.Dispose()
    }
}
function scannerApplication {
    param(
        [Parameter(Mandatory = $true)]
        [array]$OpenPorts
    )

    if ($null -eq $OpenPorts -or $OpenPorts.Count -eq 0) {
        return
    }

    $getIpSortKey = {
        param([string]$Address)
        $parsed = $null
        if ([System.Net.IPAddress]::TryParse($Address, [ref]$parsed) -and
            $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
            $b = $parsed.GetAddressBytes()
            return [uint64](
                ([uint64]$b[0] -shl 24) -bor
                ([uint64]$b[1] -shl 16) -bor
                ([uint64]$b[2] -shl 8) -bor
                [uint64]$b[3]
            )
        }
        return [uint64]::MaxValue
    }

    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    $isWin = ($PSVersionTable.PSVersion.Major -lt 6) -or $IsWindows
    $llrtBinaryName = if ($isWin -and $arch -eq 'X64') {
        'llrt-windows-x64-no-sdk.exe'
    }
    elseif ($IsLinux -and $arch -eq 'X64') {
        'llrt-linux-x64-no-sdk'
    }
    elseif ($IsMacOS -and $arch -eq 'Arm64') {
        'llrt-darwin-arm64-no-sdk'
    }
    else {
        $null
    }

    $llrtCmd = $null
    if ($null -ne $llrtBinaryName) {
        $searchDir = if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $PSScriptRoot } else { (Get-Location).Path }
        for ($i = 0; $i -lt 5 -and -not [string]::IsNullOrEmpty($searchDir); $i++) {
            $candidate = [System.IO.Path]::Combine($searchDir, 'Runtime', $llrtBinaryName)
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                $llrtCmd = $candidate
                break
            }
            $parentObj = [System.IO.Directory]::GetParent($searchDir)
            $searchDir = if ($null -ne $parentObj) { $parentObj.FullName } else { $null }
        }
    }

    $llrtSucceeded = $false

    if ($null -ne $llrtCmd) {
        $scriptPath = [System.IO.Path]::Combine($PSScriptRoot, 'ScannerApplication.js')

        if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
            Write-Host "`n[!] LLRT script not found at $scriptPath." @Pen
            Write-Host "[*] Falling back to native PowerShell Layer 7 scanning on $($OpenPorts.Count) open port..." @Cha
        }
        else {
            if (-not $isWin) {
                $isExecutable = $false
                try {
                    if ($null -ne [System.IO.File].GetMethod('GetUnixFileMode', [type[]]@([string]))) {
                        $unixMode = [System.IO.File]::GetUnixFileMode($llrtCmd)
                        $isExecutable = (([int]$unixMode) -band 0x49) -ne 0
                    }
                }
                catch { }

                if (-not $isExecutable -and (Get-Command chmod -ErrorAction SilentlyContinue)) {
                    try { & chmod +x $llrtCmd 2>$null } catch { Write-Debug "chmod skipped: $($_.Exception.Message)" }
                }
            }

            Write-Host "`n[+] LLRT engine detected. Using LLRT for Layer 7 optimization..." @Net
            $tempFile = [System.IO.Path]::GetTempFileName()

            try {
                $payloadItems = @($OpenPorts | ForEach-Object {
                    [PSCustomObject]@{
                        Host       = [string]$_.Host
                        Port       = [int]$_.Port
                        L4_Service = [string]$_.L4_Service
                    }
                })
                $jsonPayload = ConvertTo-Json -InputObject $payloadItems -Depth 4 -Compress
                [System.IO.File]::WriteAllText($tempFile, $jsonPayload, [System.Text.UTF8Encoding]::new($false))

                $stdoutLines = [System.Collections.Generic.List[string]]::new()
                $stderrLines = [System.Collections.Generic.List[string]]::new()
                $global:LASTEXITCODE = 0

                & $llrtCmd $scriptPath $tempFile 2>&1 | ForEach-Object {
                    if ($_ -is [System.Management.Automation.ErrorRecord]) {
                        $stderrLines.Add($_.ToString())
                    }
                    else {
                        $stdoutLines.Add([string]$_)
                    }
                }

                $exitCode   = $LASTEXITCODE
                $llrtOutput = ($stdoutLines -join "").Trim()

                if ($exitCode -ne 0) {
                    $errDetail = ($stderrLines -join " ").Trim()
                    if ([string]::IsNullOrWhiteSpace($errDetail)) { $errDetail = "Exit code $exitCode" }
                    throw "LLRT exited with error ($exitCode): $errDetail"
                }

                if ([string]::IsNullOrWhiteSpace($llrtOutput)) {
                    throw "LLRT returned empty output."
                }

                $parsedOutput = $llrtOutput | ConvertFrom-Json -ErrorAction Stop
                $l7Output     = @($parsedOutput | Where-Object { $null -ne $_ })
                $llrtSucceeded = $true

                if ($l7Output.Count -gt 0) {
                    $l7Output | ForEach-Object {
                        $dto = [HostResult]::new($_.Host)
                        $dto.Port = [int]$_.Port
                        $dto.Service = $_.L4_Service
                        $dto.L7Banner = $_.L7_Banner
                        $dto
                    } |
                    Sort-Object -Property { & $getIpSortKey $_.IPAddress }, IPAddress, { [int]$_.Port } |
                    Select-Object IPAddress, Port, Service, L7Banner |
                    Format-Table -AutoSize
                }
                else {
                    Write-Host "`nNo service returns a banner at Layer 7 (LLRT Engine)." @Cha
                }
            }
            catch {
                Write-Host "`n[!] LLRT execution failed. Error: $($_.Exception.Message)" @Pen
                Write-Host "[*] Falling back to native PowerShell Layer 7 scanning on $($OpenPorts.Count) open port..." @Cha
            }
            finally {
                if (Test-Path -LiteralPath $tempFile) {
                    Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
    else {
        Write-Host "`n[!] LLRT binary not found for current OS/Architecture ($arch)." @Cha
        Write-Host "Starting native PowerShell Layer 7 scanning on $($OpenPorts.Count) open port..." @Net
    }

    if (-not $llrtSucceeded) {
        $hasHttpsTargets = (@($OpenPorts | Where-Object { [int]$_.Port -in 443, 8443 })).Count -gt 0
        if ($hasHttpsTargets -and -not ('GarudaTlsHelper' -as [type])) {
            try {
                Add-Type -TypeDefinition @"
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class GarudaTlsHelper {
    public static readonly RemoteCertificateValidationCallback AcceptAnyCertificate =
        delegate (object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors sslPolicyErrors) {
            return true;
        };
}
"@ -ErrorAction Stop
            }
            catch {
                Write-Debug "GarudaTlsHelper compile skipped: $($_.Exception.Message)"
            }
        }

        $l7Result = [System.Collections.Concurrent.ConcurrentDictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)

        $OpenPorts | ForEach-Object -Parallel {
            $item       = $_
            $target     = [string]$item.Host
            $portInt    = [int]$item.Port
            $key        = "${target}:${portInt}"
            $banner     = "No Banner / Timeout"

            $tcpClient  = $null
            $connect    = $null
            $waitHandle = $null
            $stream     = $null
            $sslStream  = $null
            $writer     = $null
            $readerCts  = $null

            try {
                $tcpClient  = [System.Net.Sockets.TcpClient]::new()
                $connect    = $tcpClient.BeginConnect($target, $portInt, $null, $null)
                $waitHandle = $connect.AsyncWaitHandle

                if ($waitHandle.WaitOne(1000) -and $tcpClient.Connected) {
                    $tcpClient.EndConnect($connect)

                    $stream = $tcpClient.GetStream()
                    $stream.ReadTimeout  = 2000
                    $stream.WriteTimeout = 2000
                    $activeStream = $stream

                    if ($portInt -in 443, 8443) {
                        $sslStream = [System.Net.Security.SslStream]::new($stream, $true)
                        $sslOptions = [System.Net.Security.SslClientAuthenticationOptions]::new()
                        $sslOptions.TargetHost = $target
                        if ('GarudaTlsHelper' -as [type]) {
                            $sslOptions.RemoteCertificateValidationCallback = [GarudaTlsHelper]::AcceptAnyCertificate
                        }

                        $sslTask = $sslStream.AuthenticateAsClientAsync($sslOptions)
                        if ($sslTask.Wait(1500)) {
                            $sslTask.GetAwaiter().GetResult()
                            $activeStream = $sslStream
                        }
                        else {
                            throw [System.TimeoutException]::new("SSL Handshake Timeout")
                        }
                    }

                    $isHttpPort = $portInt -in 80, 8080, 443, 8443
                    if ($isHttpPort) {
                        $hostHeader = if ($target.Contains(':') -and -not $target.StartsWith('[')) { "[$target]" } else { $target }
                        if ($portInt -notin 80, 443) {
                            $hostHeader = "${hostHeader}:${portInt}"
                        }

                        $writer = [System.IO.StreamWriter]::new($activeStream, [System.Text.UTF8Encoding]::new($false), 1024, $true)
                        $writer.NewLine = "`r`n"
                        $writer.WriteLine("HEAD / HTTP/1.1")
                        $writer.WriteLine("Host: $hostHeader")
                        $writer.WriteLine("User-Agent: Garuda/1.0")
                        $writer.WriteLine("Connection: close")
                        $writer.WriteLine("")
                        $writer.Flush()
                    }

                    $buffer = [byte[]]::new(4096)
                    $readerCts = [System.Threading.CancellationTokenSource]::new(2000)
                    $bytesRead = $activeStream.ReadAsync($buffer, 0, $buffer.Length, $readerCts.Token).GetAwaiter().GetResult()

                    if ($bytesRead -gt 0) {
                        $rawText   = [System.Text.Encoding]::UTF8.GetString($buffer, 0, $bytesRead)
                        $firstLine = ($rawText -split '\r?\n', 2)[0]

                        $cleaned = [regex]::Replace($firstLine, '\x1b\[[0-?]*[ -/]*[@-~]', '')
                        $cleaned = ([regex]::Replace($cleaned, '[\x00-\x1f\x7f-\x9f]', ' ') -replace '\s+', ' ').Trim()

                        if ($isHttpPort -and -not [string]::IsNullOrWhiteSpace($cleaned)) {
                            $serverMatch = [regex]::Match($rawText, '(?im)^Server:\s*([^\r\n]+)')
                            if ($serverMatch.Success) {
                                $srv = [regex]::Replace($serverMatch.Groups[1].Value, '\x1b\[[0-?]*[ -/]*[@-~]', '')
                                $srv = ([regex]::Replace($srv, '[\x00-\x1f\x7f-\x9f]', ' ') -replace '\s+', ' ').Trim()
                                if (-not [string]::IsNullOrWhiteSpace($srv)) {
                                    $cleaned = "$cleaned ($srv)"
                                }
                            }
                        }

                        if ($cleaned.Length -gt 200) {
                            $cleaned = "$($cleaned.Substring(0, 200))..."
                        }

                        if (-not [string]::IsNullOrWhiteSpace($cleaned)) {
                            $banner = $cleaned
                        }
                    }
                }
            }
            catch [System.OperationCanceledException] {
                $banner = "No Banner / Timeout"
            }
            catch [System.AggregateException] {
                $innerMsg = if ($null -ne $_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }
                $banner = "Error: $innerMsg"
            }
            catch {
                $banner = "Error: $($_.Exception.Message)"
            }
            finally {
                if ($null -ne $readerCts)  { $readerCts.Dispose() }
                if ($null -ne $writer)     { $writer.Dispose() }
                if ($null -ne $sslStream)  { $sslStream.Dispose() }
                if ($null -ne $stream)     { $stream.Dispose() }
                if ($null -ne $tcpClient)  { $tcpClient.Dispose() }
                if ($null -ne $waitHandle) { $waitHandle.Dispose() }
            }

            $r = [PSCustomObject]@{
                Host       = $target
                Port       = $portInt
                L4_Service = $item.L4_Service
                L7_Banner  = $banner
            }
            $localResult = $using:l7Result
            $localResult[$key] = $r
        } @ThrottleCreat

        $validL7 = @($l7Result.Values | Where-Object { $_.L7_Banner -ne "No Banner / Timeout" })

        if ($validL7.Count -gt 0) {
            $validL7 | ForEach-Object {
                $dto = [HostResult]::new($_.Host)
                $dto.Port = [int]$_.Port
                $dto.Service = $_.L4_Service
                $dto.L7Banner = $_.L7_Banner
                $dto
            } |
            Sort-Object -Property { & $getIpSortKey $_.IPAddress }, IPAddress, { [int]$_.Port } |
            Select-Object IPAddress, Port, Service, L7Banner |
            Format-Table -AutoSize
        }
        else {
            Write-Host "`nNo service returns a banner at Layer 7." @Cha
        }
    }
}
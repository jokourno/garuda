$urlHelperFiles = @(
    'UrlFormatter.ps1'
    'UrlNetwork.ps1'
    'UrlSandbox.ps1'
    'UrlTracer.ps1'
    'UrlScriptAnalyzer.ps1'
    'UrlConfig.ps1'
    'UrlScanClient.ps1'
)

foreach ($helperFile in $urlHelperFiles) {
    $helperPath = Join-Path $PSScriptRoot $helperFile
    if (Test-Path $helperPath) {
        . $helperPath
    }
}

function url {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$target
    )

    $styles           = Get-UrlStyles
    $cha              = $styles.Cha
    $pen              = $styles.Pen
    $maxResponseBytes = 5 * 1024 * 1024
    $regexTimeout     = [TimeSpan]::FromSeconds(2)

    $initialUri = $null
    if (-not [System.Uri]::TryCreate($target, [System.UriKind]::Absolute, [ref]$initialUri)) {
        Write-Host "[!] Format URL tidak valid: '$target'" @pen
        return
    }

    $initialCheck = Test-SafePublicUri -Uri $initialUri
    if (-not $initialCheck.Safe) {
        Write-Host "[!] Diblokir: Target '$target' -> $($initialCheck.Reason)" @pen
        return
    }

    $config = Get-UrlScanConfig -ScriptRoot $PSScriptRoot -Styles $styles
    if (-not $config) { return }

    $hasJint = Initialize-JintEngine `
        -BaseScriptRoot $PSScriptRoot `
        -InvocationScriptName $MyInvocation.ScriptName `
        -PenStyle $pen

    $httpContext   = New-UrlHttpClient -MaxResponseBytes $maxResponseBytes
    $handler       = $httpContext.Handler
    $client        = $httpContext.Client
    $detectedItems = [System.Collections.Generic.List[PSCustomObject]]::new()
    $seenUrls      = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $jsSandbox     = $null

    try {
        if ($initialUri.Scheme -eq 'https') {
            Invoke-UrlTlsInspection `
                -Uri $initialUri `
                -DetectedItems $detectedItems `
                -SeenUrls $seenUrls `
                -PenStyle $pen
        }

        $traceResult = Invoke-UrlRedirectTrace `
            -InitialUri $initialUri `
            -Client $client `
            -MaxResponseBytes $maxResponseBytes `
            -DetectedItems $detectedItems `
            -SeenUrls $seenUrls `
            -Styles $styles

        if ($traceResult.Completed) {
            $uniqueUrls = Get-UniqueDetectedUrls -DetectedItems $detectedItems
            if ($uniqueUrls.Count -gt 0) {
                Invoke-UrlScanVerification -Urls $uniqueUrls -Config $config -Styles $styles
            }
            return
        }

        if ([string]::IsNullOrWhiteSpace($traceResult.Html)) {
            $uniqueUrls = Get-UniqueDetectedUrls -DetectedItems $detectedItems
            if ($uniqueUrls.Count -gt 0) {
                Invoke-UrlScanVerification -Urls $uniqueUrls -Config $config -Styles $styles
            }
            else {
                Write-Host "Error: Empty or blocked response body from target." @pen
            }
            return
        }

        $assets = Get-HtmlNetworkAssets `
            -Html $traceResult.Html `
            -FinalUri $traceResult.FinalUri `
            -RegexTimeout $regexTimeout `
            -DetectedItems $detectedItems `
            -SeenUrls $seenUrls `
            -ChaStyle $cha

        if ($hasJint) {
            $jsSandbox = New-JsPageSandbox -BaseUri $traceResult.FinalUri -PenStyle $pen
            if ($null -eq $jsSandbox) { $hasJint = $false }
        }

        Invoke-UrlScriptAnalysis `
            -ScriptQueue $assets.ScriptQueue `
            -ExternalScriptCount $assets.JsFilesToScan.Count `
            -FinalUri $traceResult.FinalUri `
            -Client $client `
            -MaxResponseBytes $maxResponseBytes `
            -RegexTimeout $regexTimeout `
            -HasJint $hasJint `
            -JsSandbox $jsSandbox `
            -DetectedItems $detectedItems `
            -SeenUrls $seenUrls `
            -ChaStyle $cha

        $uniqueUrls = Get-UniqueDetectedUrls -DetectedItems $detectedItems
        if ($uniqueUrls.Count -gt 0) {
            Invoke-UrlScanVerification -Urls $uniqueUrls -Config $config -Styles $styles
        }
    }
    catch {
        $rootMsg = Get-UrlRootErrorMessage -Exception $_.Exception
        Write-Host "Error tracing URL '$(ConvertTo-UrlSanitizedText $target)': $(ConvertTo-UrlSanitizedText $rootMsg)" @pen
    }
    finally {
        if ($null -ne $jsSandbox -and $null -ne $jsSandbox.Cts) {
            $jsSandbox.Cts.Dispose()
        }
        if ($null -ne $client) { $client.Dispose() }
        if ($null -ne $handler) { $handler.Dispose() }
    }
}
function Invoke-UrlScriptAnalysis {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[PSCustomObject]]$ScriptQueue,

        [Parameter(Mandatory = $true)]
        [int]$ExternalScriptCount,

        [Parameter(Mandatory = $true)]
        [System.Uri]$FinalUri,

        [Parameter(Mandatory = $true)]
        [System.Net.Http.HttpClient]$Client,

        [Parameter(Mandatory = $true)]
        [int]$MaxResponseBytes,

        [Parameter(Mandatory = $true)]
        [TimeSpan]$RegexTimeout,

        [Parameter(Mandatory = $true)]
        [bool]$HasJint,

        [AllowNull()]
        [psobject]$JsSandbox,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[PSCustomObject]]$DetectedItems,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]]$SeenUrls,

        [hashtable]$ChaStyle = @{}
    )

    $engineStatus = if ($HasJint) { "Jint Sandbox Active (Hardened)" } else { "Static Regex Only" }
    Write-Host "[*] Scanning JavaScript Endpoints ($ExternalScriptCount external scripts | $engineStatus)..." @ChaStyle

    $jsUrlPattern = 'https?://[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:/[^\s"'')\]}<>`]*)?'
    $noisePattern = '^https?://(?:www\.w3\.org/(?:2000/svg|1999/(?:xhtml|xlink)|XML)|schemas\.openxmlformats\.org|purl\.org/dc)/?'
    $allJsErrors  = [System.Collections.Generic.List[string]]::new()

    $extractStaticJsUrls = {
        param([string]$Code, [string]$Initiator)
        if ([string]::IsNullOrWhiteSpace($Code)) { return }
        try {
            $jsMatches = [regex]::Matches($Code, $jsUrlPattern, [System.Text.RegularExpressions.RegexOptions]::None, $RegexTimeout)
            foreach ($jm in $jsMatches) {
                $foundEndpoint = ConvertTo-UrlSanitizedText ($jm.Value.TrimEnd('.', ',', ';'))
                if ($foundEndpoint -match $noisePattern) { continue }

                $checkUri = $null
                if ([System.Uri]::TryCreate($foundEndpoint, [System.UriKind]::Absolute, [ref]$checkUri)) {
                    if ($SeenUrls.Add("JS|$foundEndpoint")) {
                        $DetectedItems.Add([PSCustomObject]@{
                            Layer       = 'JS-Scan'
                            Type        = 'Endpoint'
                            Initiator   = $Initiator
                            DetectedUrl = $foundEndpoint
                        })
                    }
                }
            }
        }
        catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
            $allJsErrors.Add("[$Initiator] Regex timeout during static JS scan")
        }
    }

    foreach ($item in $ScriptQueue) {
        if ($item.Kind -eq 'Inline') {
            $innerCode = if ($null -eq $item.InnerCode) { '' } else { [string]$item.InnerCode }

            if ($HasJint -and $null -ne $JsSandbox) {
                try {
                    Reset-JintConstraints -Engine $JsSandbox.Engine
                    [void]$JsSandbox.Engine.Invoke($JsSandbox.SetCurrentScript, [object[]]@('', $innerCode))
                    [void]$JsSandbox.Engine.Execute($innerCode)
                }
                catch {
                    $allJsErrors.Add("[inline] $(ConvertTo-UrlSanitizedText $_.Exception.Message)")
                }
            }

            & $extractStaticJsUrls $innerCode '[inline]'
        }
        elseif ($item.Kind -eq 'External') {
            $jsUrl       = $item.Url
            $jsUriObj    = [System.Uri]$jsUrl
            $rawSeg      = if ($jsUriObj.Segments.Count -gt 0) { $jsUriObj.Segments[-1] } else { $jsUriObj.Host }
            $jsInitiator = ConvertTo-UrlSanitizedText $rawSeg
            $innerCode   = if ($null -eq $item.InnerCode) { '' } else { [string]$item.InnerCode }

            $jsCheck = Test-SafePublicUri -Uri $jsUriObj
            if (-not $jsCheck.Safe) {
                $allJsErrors.Add("[$jsInitiator] Diblokir -> $($jsCheck.Reason)")
                continue
            }

            $jsResp = $null
            try {
                $jsResp = $Client.GetAsync($jsUriObj, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
                if (-not $jsResp.IsSuccessStatusCode) {
                    $allJsErrors.Add("[$jsInitiator] HTTP $([int]$jsResp.StatusCode)")
                    continue
                }
                $jsContent = Read-SafeHttpResponseString -Response $jsResp -MaxBytes $MaxResponseBytes

                if ($HasJint -and $null -ne $JsSandbox -and -not [string]::IsNullOrWhiteSpace($jsContent)) {
                    try {
                        Reset-JintConstraints -Engine $JsSandbox.Engine
                        [void]$JsSandbox.Engine.Invoke($JsSandbox.SetCurrentScript, [object[]]@([string]$jsUrl, $innerCode))
                        [void]$JsSandbox.Engine.Execute($jsContent)
                    }
                    catch {
                        $allJsErrors.Add("[$jsInitiator] $(ConvertTo-UrlSanitizedText $_.Exception.Message)")
                    }
                }

                & $extractStaticJsUrls $jsContent $jsInitiator
            }
            catch {
                $rootErr = Get-UrlRootErrorMessage -Exception $_.Exception
                $allJsErrors.Add("[$jsInitiator] Fetch/Read error: $(ConvertTo-UrlSanitizedText $rootErr)")
                continue
            }
            finally {
                if ($null -ne $jsResp) { $jsResp.Dispose() }
            }
        }
    }

    if ($HasJint -and $null -ne $JsSandbox) {
        try {
            Reset-JintConstraints -Engine $JsSandbox.Engine
            [void]$JsSandbox.Engine.Invoke($JsSandbox.TriggerLifecycle, [object[]]@())
        }
        catch {
            $allJsErrors.Add("[lifecycle] $(ConvertTo-UrlSanitizedText $_.Exception.Message)")
        }

        foreach ($rawHit in $JsSandbox.Captured) {
            $resolvedDyn = $null
            if ([System.Uri]::TryCreate($FinalUri, $rawHit, [ref]$resolvedDyn)) {
                if ($resolvedDyn.Scheme -in 'http', 'https', 'ws', 'wss') {
                    $absDyn = ConvertTo-UrlSanitizedText $resolvedDyn.AbsoluteUri
                    if ($absDyn -notmatch $noisePattern -and $SeenUrls.Add("JSRT|$absDyn")) {
                        $DetectedItems.Add([PSCustomObject]@{
                            Layer       = 'JS-Runtime'
                            Type        = 'DynamicEndpoint'
                            Initiator   = ConvertTo-UrlSanitizedText "$($FinalUri.Host) (DOM/JS)"
                            DetectedUrl = $absDyn
                        })
                    }
                }
            }
        }
    }

    if ($allJsErrors.Count -gt 0) {
        foreach ($diag in ($allJsErrors | Select-Object -Unique -First 5)) {
            Write-Host "    [i] Diagnostic: $diag" @ChaStyle
        }
    }
}
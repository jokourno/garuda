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

    foreach ($item in $ScriptQueue) {
        if ($item.Kind -eq 'Inline') {
            if ($HasJint) {
                $escInner = ConvertTo-JsEscapedString $item.InnerCode
                try {
                    Reset-JintConstraints -Engine $JsSandbox.Engine
                    $JsSandbox.Engine.Execute("__setCurrentScript('', '$escInner');") | Out-Null
                    $JsSandbox.Engine.Execute($item.InnerCode) | Out-Null
                }
                catch {
                    $allJsErrors.Add("[inline] $(ConvertTo-UrlSanitizedText $_.Exception.Message)")
                }
            }
        }
        elseif ($item.Kind -eq 'External') {
            $jsUrl       = $item.Url
            $jsUriObj    = [System.Uri]$jsUrl
            $jsInitiator = ConvertTo-UrlSanitizedText $jsUriObj.Segments[-1]

            $jsCheck = Test-SafePublicUri -Uri $jsUriObj
            if (-not $jsCheck.Safe) {
                $allJsErrors.Add("[$jsInitiator] Diblokir -> $($jsCheck.Reason)")
                continue
            }

            try {
                $jsResp = $Client.GetAsync($jsUriObj).GetAwaiter().GetResult()
                try {
                    if (-not $jsResp.IsSuccessStatusCode) {
                        $allJsErrors.Add("[$jsInitiator] HTTP $([int]$jsResp.StatusCode)")
                        continue
                    }
                    $jsContent = Read-SafeHttpResponseString -Response $jsResp -MaxBytes $MaxResponseBytes
                }
                finally {
                    $jsResp.Dispose()
                }

                if ($HasJint -and -not [string]::IsNullOrWhiteSpace($jsContent)) {
                    $escSrc   = ConvertTo-JsEscapedString $jsUrl
                    $escInner = ConvertTo-JsEscapedString $item.InnerCode
                    try {
                        Reset-JintConstraints -Engine $JsSandbox.Engine
                        $JsSandbox.Engine.Execute("__setCurrentScript('$escSrc', '$escInner');") | Out-Null
                        $JsSandbox.Engine.Execute($jsContent) | Out-Null
                    }
                    catch {
                        $allJsErrors.Add("[$jsInitiator] $(ConvertTo-UrlSanitizedText $_.Exception.Message)")
                    }
                }

                $jsMatches = [regex]::Matches($jsContent, $jsUrlPattern, [System.Text.RegularExpressions.RegexOptions]::None, $RegexTimeout)
                foreach ($jm in $jsMatches) {
                    $foundEndpoint = ConvertTo-UrlSanitizedText ($jm.Value.TrimEnd('.', ',', ';'))
                    if ($foundEndpoint -match $noisePattern) { continue }

                    $checkUri = $null
                    if ([System.Uri]::TryCreate($foundEndpoint, [System.UriKind]::Absolute, [ref]$checkUri)) {
                        if ($SeenUrls.Add("JS|$foundEndpoint")) {
                            $DetectedItems.Add([PSCustomObject]@{
                                Layer       = 'JS-Scan'
                                Type        = 'Endpoint'
                                Initiator   = $jsInitiator
                                DetectedUrl = $foundEndpoint
                            })
                        }
                    }
                }
            }
            catch {
                $rootErr = Get-UrlRootErrorMessage -Exception $_.Exception
                $allJsErrors.Add("[$jsInitiator] Fetch/Read error: $(ConvertTo-UrlSanitizedText $rootErr)")
                continue
            }
        }
    }

    if ($HasJint) {
        try {
            Reset-JintConstraints -Engine $JsSandbox.Engine
            $JsSandbox.Engine.Execute("__triggerLifecycle();") | Out-Null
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
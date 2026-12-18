function Invoke-UrlRedirectTrace {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [System.Uri]$InitialUri,

        [Parameter(Mandatory = $true)]
        [System.Net.Http.HttpClient]$Client,

        [Parameter(Mandatory = $true)]
        [int]$MaxResponseBytes,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[PSCustomObject]]$DetectedItems,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]]$SeenUrls,

        [Parameter(Mandatory = $true)]
        [hashtable]$Styles
    )

    $cha = $Styles.Cha
    $pen = $Styles.Pen

    Write-Host "`n[*] Tracing Redirect Chain..." @cha

    $currentUrl  = $InitialUri.AbsoluteUri
    $maxHops     = 10
    $hopCount    = 0
    $finalHtml   = $null
    $finalUriObj = $InitialUri

    while ($hopCount -lt $maxHops) {
        $hopCount++
        $hopUri = [System.Uri]$currentUrl

        $hopCheck = Test-SafePublicUri -Uri $hopUri
        if (-not $hopCheck.Safe) {
            Write-Host "    [BLOCKED] $(ConvertTo-UrlSanitizedText $currentUrl) -> $($hopCheck.Reason)" @pen
            break
        }

        $response = $null
        try {
            try {
                $response = $Client.GetAsync($hopUri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            }
            catch {
                $rootErr = Get-UrlRootErrorMessage -Exception $_.Exception
                if ($hopCount -eq 1 -and $hopUri.Scheme -eq 'https') {
                    Write-Host "    [!] HTTPS failed ($(ConvertTo-UrlSanitizedText $rootErr)) -> Falling back to HTTP..." @pen
                    $uriBuilder = [System.UriBuilder]::new($hopUri)
                    $uriBuilder.Scheme = 'http'
                    if ($uriBuilder.Port -eq 443) { $uriBuilder.Port = -1 }

                    $fallbackUri   = $uriBuilder.Uri
                    $fallbackCheck = Test-SafePublicUri -Uri $fallbackUri
                    if (-not $fallbackCheck.Safe) {
                        Write-Host "    [BLOCKED] $(ConvertTo-UrlSanitizedText $fallbackUri.AbsoluteUri) -> $($fallbackCheck.Reason)" @pen
                        break
                    }

                    $currentUrl  = $fallbackUri.AbsoluteUri
                    $finalUriObj = $fallbackUri
                    $hopUri      = $fallbackUri
                    $response    = $Client.GetAsync($hopUri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
                }
                else {
                    throw
                }
            }

            $statusCode = [int]$response.StatusCode
            $cleanHop   = ConvertTo-UrlSanitizedText $currentUrl

            Write-Host "    [$statusCode] $cleanHop" @cha

            if ($SeenUrls.Add("Redirect|$cleanHop")) {
                $DetectedItems.Add([PSCustomObject]@{
                    Layer       = 'Redirect'
                    Type        = 'Document'
                    Initiator   = if ($hopCount -eq 1) { 'Initial Request' } else { "Hop $($hopCount - 1)" }
                    DetectedUrl = $cleanHop
                })
            }

            if ($statusCode -in 301, 302, 303, 307, 308 -and $response.Headers.Location) {
                $nextUri = $response.Headers.Location
                if (-not $nextUri.IsAbsoluteUri) {
                    $resolvedNext = $null
                    if (-not [System.Uri]::TryCreate($hopUri, $nextUri, [ref]$resolvedNext)) {
                        Write-Host "    [!] Invalid redirect Location header from $cleanHop" @pen
                        break
                    }
                    $nextUri = $resolvedNext
                }
                $currentUrl  = $nextUri.AbsoluteUri
                $finalUriObj = $nextUri
            }
            else {
                $mediaType = if ($response.Content.Headers.ContentType -and $response.Content.Headers.ContentType.MediaType) {
                    $response.Content.Headers.ContentType.MediaType.ToLowerInvariant()
                }
                else { "" }

                $isNonHtmlBinary = ($mediaType -ne "") -and (
                    $mediaType -notmatch '^(text/|application/(xhtml\+xml|xml|json|javascript|x-javascript))'
                )

                if ($isNonHtmlBinary) {
                    $contentLen = if ($null -ne $response.Content.Headers.ContentLength) { "$($response.Content.Headers.ContentLength) bytes" } else { "unknown size" }
                    $cleanMedia = ConvertTo-UrlSanitizedText $mediaType
                    Write-Host "    [!] Non-HTML Payload Detected: $cleanMedia ($contentLen)" @pen

                    if ($SeenUrls.Add("Payload|$cleanHop")) {
                        $DetectedItems.Add([PSCustomObject]@{
                            Layer       = 'Payload'
                            Type        = "File ($cleanMedia)"
                            Initiator   = ConvertTo-UrlSanitizedText $finalUriObj.Host
                            DetectedUrl = $cleanHop
                        })
                    }

                    return [PSCustomObject]@{
                        Completed = $true
                        Html      = $null
                        FinalUri  = $finalUriObj
                    }
                }

                $finalHtml = Read-SafeHttpResponseString -Response $response -MaxBytes $MaxResponseBytes
                break
            }
        }
        finally {
            if ($null -ne $response) { $response.Dispose() }
        }
    }

    return [PSCustomObject]@{
        Completed = $false
        Html      = $finalHtml
        FinalUri  = $finalUriObj
    }
}

function Get-HtmlNetworkAssets {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Html,

        [Parameter(Mandatory = $true)]
        [System.Uri]$FinalUri,

        [Parameter(Mandatory = $true)]
        [TimeSpan]$RegexTimeout,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[PSCustomObject]]$DetectedItems,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.HashSet[string]]$SeenUrls,

        [hashtable]$ChaStyle = @{}
    )

    Write-Host "`n[*] Extracting HTML Network Assets..." @ChaStyle

    $jsFilesToScan = [System.Collections.Generic.List[string]]::new()
    $scriptQueue   = [System.Collections.Generic.List[PSCustomObject]]::new()
    $extScriptCap  = 15

    $allScriptsPattern = '<script\b(?<attrs>[^>]*)>(?<inner>[\s\S]*?)</script>'
    $allScriptMatches  = @()
    try {
        $allScriptMatches = [regex]::Matches($Html, $allScriptsPattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase, $RegexTimeout)
    }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
        Write-Host "    [!] Regex timeout while extracting script blocks; continuing with partial results." @ChaStyle
    }

    foreach ($sm in $allScriptMatches) {
        $attrs    = $sm.Groups['attrs'].Value
        $innerTxt = $sm.Groups['inner'].Value

        if ($attrs -match '(?i)\btype\s*=\s*["''](?:application/(?:ld\+)?json|text/template|text/html)["'']') {
            continue
        }

        $srcMatch = $null
        try {
            $srcMatch = [regex]::Match($attrs, '(?i)\bsrc\s*=\s*["''](?<src>[^"'']+)["'']', [System.Text.RegularExpressions.RegexOptions]::None, $RegexTimeout)
        }
        catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
            continue
        }

        if ($srcMatch -and $srcMatch.Success) {
            $rawSrc = $srcMatch.Groups['src'].Value.Trim()
            $resU   = $null
            if ([System.Uri]::TryCreate($FinalUri, $rawSrc, [ref]$resU) -and $resU.Scheme -in 'http', 'https') {
                $absSrc = ConvertTo-UrlSanitizedText $resU.AbsoluteUri
                if ($absSrc -notin $jsFilesToScan -and $jsFilesToScan.Count -lt $extScriptCap) {
                    $jsFilesToScan.Add($absSrc)
                    $scriptQueue.Add([PSCustomObject]@{
                        Kind      = 'External'
                        Url       = $absSrc
                        InnerCode = $innerTxt.Trim()
                    })
                }
            }
        }
        elseif (-not [string]::IsNullOrWhiteSpace($innerTxt)) {
            $scriptQueue.Add([PSCustomObject]@{
                Kind      = 'Inline'
                Url       = ''
                InnerCode = $innerTxt
            })
        }
    }

    $tagPattern  = '<(?<tag>script|iframe|link|img|source|form|object|embed)\b[^>]*?\b(?:src|href|action|data)\s*=\s*["''](?<val>[^"'']+)["''][^>]*>'
    $htmlMatches = @()
    try {
        $htmlMatches = [regex]::Matches($Html, $tagPattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase, $RegexTimeout)
    }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
        Write-Host "    [!] Regex timeout while extracting HTML asset tags; continuing with partial results." @ChaStyle
    }

    foreach ($m in $htmlMatches) {
        $tagName = $m.Groups['tag'].Value.ToLower()
        $rawVal  = $m.Groups['val'].Value.Trim()

        if ($rawVal -match '^(data:|javascript:|mailto:|tel:|#)') { continue }

        $resolvedUri = $null
        if ([System.Uri]::TryCreate($FinalUri, $rawVal, [ref]$resolvedUri)) {
            if ($resolvedUri.Scheme -notin 'http', 'https') { continue }
            $absUrl = ConvertTo-UrlSanitizedText $resolvedUri.AbsoluteUri

            $assetType = switch ($tagName) {
                'script' { 'Script' }
                'iframe' { 'Iframe' }
                'link'   { 'Stylesheet/Link' }
                'img'    { 'Image' }
                'source' { 'Media' }
                'form'   { 'FormAction' }
                'object' { 'Object' }
                'embed'  { 'Embed' }
                default  { 'Asset' }
            }

            if ($SeenUrls.Add("HTML|$absUrl")) {
                $DetectedItems.Add([PSCustomObject]@{
                    Layer       = 'HTML'
                    Type        = $assetType
                    Initiator   = ConvertTo-UrlSanitizedText $FinalUri.Host
                    DetectedUrl = $absUrl
                })
            }
        }
    }

    $metaRefreshPattern = '<meta\b[^>]*?http-equiv=["'']refresh["''][^>]*?content=["''][^"'']*?\burl\s*=\s*(?<url>[^"'';\s>]+)'
    $metaMatches = @()
    try {
        $metaMatches = [regex]::Matches($Html, $metaRefreshPattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase, $RegexTimeout)
    }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
        Write-Host "    [!] Regex timeout while extracting meta refresh tags; continuing with partial results." @ChaStyle
    }

    foreach ($mm in $metaMatches) {
        $rawMetaUrl = $mm.Groups['url'].Value.Trim()
        $resMetaUri = $null
        if ([System.Uri]::TryCreate($FinalUri, $rawMetaUrl, [ref]$resMetaUri) -and $resMetaUri.Scheme -in 'http', 'https') {
            $absMeta = ConvertTo-UrlSanitizedText $resMetaUri.AbsoluteUri
            if ($SeenUrls.Add("HTML|$absMeta")) {
                $DetectedItems.Add([PSCustomObject]@{
                    Layer       = 'HTML'
                    Type        = 'MetaRefresh'
                    Initiator   = ConvertTo-UrlSanitizedText $FinalUri.Host
                    DetectedUrl = $absMeta
                })
            }
        }
    }

    return [PSCustomObject]@{
        JsFilesToScan = $jsFilesToScan
        ScriptQueue   = $scriptQueue
    }
}
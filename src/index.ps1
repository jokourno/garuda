[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Discover')]
    [Parameter(Mandatory = $true, ParameterSetName = 'QuickScan')]
    [Parameter(Mandatory = $true, ParameterSetName = 'FullScan')]
    [ValidateNotNullOrEmpty()]
    [string[]]$targets,

    [Parameter(ParameterSetName = 'Help')]
    [switch]$help,
    [Parameter(Mandatory = $true, ParameterSetName = 'Discover')]
    [switch]$discover,
    [Parameter(Mandatory = $true, ParameterSetName = 'QuickScan')]
    [switch]$quickScan,
    [Parameter(Mandatory = $true, ParameterSetName = 'FullScan')]
    [switch]$fullScan,

    [Parameter(Mandatory = $true, ParameterSetName = 'Tracer')]
    [ValidateNotNullOrEmpty()]
    [string[]]$tracer,

    [Parameter(ParameterSetName = 'FullScan')]
    [ValidateRange(1, 65535)]
    [int]$pMin = 1,

    [Parameter(ParameterSetName = 'FullScan')]
    [ValidateRange(1, 65535)]
    [int]$pMax = 65535,

    [Parameter(ParameterSetName = 'FullScan')]
    [ValidateNotNullOrEmpty()]
    [string[]]$ports
)

. "$([System.IO.Path]::Combine($PSScriptRoot, 'Runtime', 'Themes.ps1'))"
. "$([System.IO.Path]::Combine($PSScriptRoot, 'Engine.ps1'))"

showBanner

Write-Information @"
   Debugging information
-----------------------------
mode      : $($PSCmdlet.ParameterSetName)
pMin      : $pMin
pMax      : $pMax
quickScan : $($quickScan.IsPresent)
Targets   : $($targets -join ', ')
Tracer    : $($tracer -join ', ')
Ports     : $($ports -join ', ')
-----------------------------
"@

switch ($PSCmdlet.ParameterSetName) {
    'Help'      { helpEngine; return }
    'Tracer'    { tracerEngine -entity $tracer; return }
    'Discover'  { discoverEngine -targets $targets; return }
    'QuickScan' { quickScanEngine -targets $targets; return }
    'FullScan'  {
        if ($pMin -gt $pMax) {
            Write-Error "Parameter -pMin ($pMin) cannot be greater than -pMax ($pMax)."
            return
        }

        $fullScanParams = @{ targets = $targets }
        foreach ($key in @('pMin', 'pMax', 'ports')) {
            if ($PSBoundParameters.ContainsKey($key)) {
                $fullScanParams[$key] = $PSBoundParameters[$key]
            }
        }

        fullScanEngine @fullScanParams
        return
    }
}
[CmdletBinding()]
param(
    [Parameter(Mandatory, ParameterSetName = 'Discover', Position = 0, ValueFromPipeline)]
    [Parameter(Mandatory, ParameterSetName = 'QuickScan', Position = 0, ValueFromPipeline)]
    [Parameter(Mandatory, ParameterSetName = 'FullScan', Position = 0, ValueFromPipeline)]
    [Parameter(Mandatory, ParameterSetName = 'Tracer', Position = 0, ValueFromPipeline)]
    [ValidateNotNullOrEmpty()]
    [string[]]$targets,

    [Parameter(ParameterSetName = 'Help')]
    [switch]$help,

    [Parameter(Mandatory, ParameterSetName = 'Discover')]
    [switch]$discover,

    [Parameter(Mandatory, ParameterSetName = 'QuickScan')]
    [switch]$quickScan,

    [Parameter(Mandatory, ParameterSetName = 'FullScan')]
    [switch]$fullScan,

    [Parameter(Mandatory, ParameterSetName = 'Tracer')]
    [switch]$tracer,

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

if ($help) {
	helpEngine
	return
}

if ($tracer) {
    if (-not $targets) {
        Write-Host "Error: You must enter an object to trace (e.g., Email)." @Pen
        return
    }

    tracerEngine -entity $targets
    return
}

if (-not $targets) {
	Write-Host "Error: You must enter the target (IP or Domain)." @Pen
	return
}

if ($quickScan) {
	if ($PSBoundParameters.ContainsKey('pMin') -or $PSBoundParameters.ContainsKey('pMax') -or $PSBoundParameters.ContainsKey('ports')) {
		Write-Host "Error: Parameter port (-pMin, -pMax, -ports) not supported in mode -quickScan." @pen
		Write-Host "Please use -fullScan to perform a scan with a custom port." @Cha
		return
	}
}

# DEBUGGING
Write-Information @"
   Debugging information
-----------------------------
pMin      : $pMin
pMax      : $pMax
quickScan : $($quickScan.IsPresent)
Targets   : $($targets -join ', ')
Ports     : $($ports -join ', ')
-----------------------------
"@

if ($discover) {
    discoverEngine -targets $targets
    return
}

if ($quickScan) {
    quickScanEngine -targets $targets
    return
}

if ($fullScan) {
    fullScanEngine -targets $targets -pMin $pMin -pMax $pMax -ports $ports
    return
}

Write-Host "Error: No scan mode specified. Use -discover, -quickScan, or -fullScan." @Pen
Write-Host "Run 'garuda -help' for usage information." @Cha
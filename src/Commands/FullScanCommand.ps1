. "$([System.IO.Path]::GetFullPath([System.IO.Path]::Combine($PSScriptRoot, '..', 'Modules', 'Scanner', 'Scanner.ps1')))"

function fullScanCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$targets,
        [int]$pMin,
        [int]$pMax,
        [string[]]$ports
    )

    $scannerParams = @{}
    foreach ($key in @('targets', 'pMin', 'pMax', 'ports')) {
        if ($PSBoundParameters.ContainsKey($key)) {
            $scannerParams[$key] = $PSBoundParameters[$key]
        }
    }

    scanner @scannerParams
}
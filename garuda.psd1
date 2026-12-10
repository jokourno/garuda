#
# Module manifest for module 'garuda'
# Generated on: 15/06/2026
#

@{
    RootModule        = 'garuda.psm1'

    ModuleVersion     = '1.1.0'
    GUID              = 'd29a73fd-5765-41f7-85b5-293592103012'
    Author            = 'Joko Purnomo'
    Copyright         = '(c) 2026 Joko Purnomo. All rights reserved.'
    Description       = 'PowerShell-based, multithreaded platform for probing remote hosts.'
    PowerShellVersion = '7.0'
    CompatiblePSEditions = @('Core')

    FunctionsToExport = @('Invoke-Garuda')
    AliasesToExport   = @('garuda')
    CmdletsToExport       = @()
    VariablesToExport     = @()

    PrivateData       = @{
        PSData = @{
            Tags       = @('Discovery', 'Scanner', 'Reconnaissance', 'Security', 'Network')
            LicenseUri = 'https://github.com/jokourno12/garuda/blob/main/LICENSE'
            ProjectUri = 'https://github.com/jokourno12/garuda'
            ReleaseNotes = @'
- Replaced Deno runtime with AWS Labs LLRT for high-performance probing mode.
- Added tracer probing capabilities.
- Improved startup latency and cross-platform compatibility.
'@
        }
    }
}
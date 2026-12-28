# Centralized theme palette (dot-source this file into the desired scope)
$Theme = @{
    Error   = @{ ForegroundColor = 'Red' }        # Critical, Error, & Destructive Actions
    Info    = @{ ForegroundColor = 'Cyan' }       # General Information & Process Headers
    Special = @{ ForegroundColor = 'Magenta' }    # Special Status, Background Process, or Sub-system
    Success = @{ ForegroundColor = 'Green' }      # Success & Normal / Safe Status
    Warning = @{ ForegroundColor = 'DarkYellow' } # Warning, Caution, & Waiting States
    Detail  = @{ ForegroundColor = 'Gray' }       # Technical Details & Secondary Text
}

# Backward-compatible aliases for existing callers
$Pen = $Theme.Error
$Net = $Theme.Info
$Inc = $Theme.Special
$App = $Theme.Success
$Cha = $Theme.Warning
$Dim = $Theme.Detail
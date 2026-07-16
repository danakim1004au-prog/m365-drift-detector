@{
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # Write-Host is deliberate in build.ps1 / report summaries (operator UX);
        # module functions return objects and use Write-Verbose/Warning properly.
        'PSAvoidUsingWriteHost'
    )
    Rules        = @{
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('7.0')
        }
    }
}

#Requires -Version 7.0
Set-StrictMode -Version Latest

$public = @(Get-ChildItem -Path "$PSScriptRoot/Public/*.ps1" -ErrorAction SilentlyContinue)
$private = @(Get-ChildItem -Path "$PSScriptRoot/Private/*.ps1" -ErrorAction SilentlyContinue)

foreach ($file in @($public) + @($private)) {
    try { . $file.FullName }
    catch { throw "Failed to import $($file.FullName): $_" }
}

Export-ModuleMember -Function $public.BaseName

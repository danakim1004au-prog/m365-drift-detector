#Requires -Modules Pester
<#
    Unit tests — no tenant required. Graph cmdlets are stubbed and mocked so
    CI asserts the module's *behaviour* (validation, fault isolation, retry,
    disconnect-always) rather than cloud state.
#>

BeforeAll {
    Import-Module "$PSScriptRoot/../src/MspGraphKit" -Force

    # Stub Graph cmdlets inside the module's session state so Pester can mock
    # them even when Microsoft.Graph.Authentication isn't installed in CI.
    InModuleScope MspGraphKit {
        function Connect-MgGraph { param($TenantId, $ClientId, $CertificateThumbprint, [switch]$NoWelcome) }
        function Disconnect-MgGraph {}
        function Invoke-MgGraphRequest { param($Method, $Uri) }
    }

    $script:validTenants = @(
        @{ tenantName = 'Contoso'; tenantId = '11111111-1111-1111-1111-111111111111'
           clientId = '22222222-2222-2222-2222-222222222222'
           certificateThumbprint = 'ABCDEF0123456789ABCDEF0123456789ABCDEF01' }
        @{ tenantName = 'Fabrikam'; tenantId = '33333333-3333-3333-3333-333333333333'
           clientId = '44444444-4444-4444-4444-444444444444'
           certificateThumbprint = 'ABCDEF0123456789ABCDEF0123456789ABCDEF02' }
    )

    function New-TenantFile {
        param($Tenants)
        $path = Join-Path $TestDrive "tenants-$([guid]::NewGuid()).json"
        $Tenants | ConvertTo-Json -AsArray | Set-Content $path
        $path
    }
}

Describe 'Get-MgkTenantConfig' {
    It 'parses a valid fleet file into typed objects' {
        $result = Get-MgkTenantConfig -Path (New-TenantFile $validTenants)
        $result | Should -HaveCount 2
        $result[0].PSObject.TypeNames | Should -Contain 'MspGraphKit.TenantConfig'
        $result[1].TenantName | Should -Be 'Fabrikam'
    }

    It 'uppercases the thumbprint' {
        $tenants = @($validTenants[0].Clone())
        $tenants[0].certificateThumbprint = $tenants[0].certificateThumbprint.ToLower()
        (Get-MgkTenantConfig -Path (New-TenantFile $tenants)).CertificateThumbprint |
            Should -BeExactly 'ABCDEF0123456789ABCDEF0123456789ABCDEF01'
    }

    It 'names the tenant and field when <field> is missing' -ForEach @(
        @{ field = 'tenantId' }, @{ field = 'clientId' }, @{ field = 'certificateThumbprint' }
    ) {
        $broken = @($validTenants[0].Clone())
        $broken[0].Remove($field)
        { Get-MgkTenantConfig -Path (New-TenantFile $broken) } |
            Should -Throw "*Contoso*$field*"
    }

    It 'rejects a malformed GUID' {
        $broken = @($validTenants[0].Clone())
        $broken[0].tenantId = 'not-a-guid'
        { Get-MgkTenantConfig -Path (New-TenantFile $broken) } | Should -Throw '*not a valid GUID*'
    }

    It 'rejects a short thumbprint' {
        $broken = @($validTenants[0].Clone())
        $broken[0].certificateThumbprint = 'ABC123'
        { Get-MgkTenantConfig -Path (New-TenantFile $broken) } | Should -Throw '*40 hex characters*'
    }
}

Describe 'Invoke-MgkTenantSweep' {
    BeforeEach {
        $script:tenants = Get-MgkTenantConfig -Path (New-TenantFile $validTenants)
        Mock -ModuleName MspGraphKit Connect-MgGraph {}
        Mock -ModuleName MspGraphKit Disconnect-MgGraph {}
    }

    It 'runs the scriptblock once per tenant and captures the data' {
        $results = $tenants | Invoke-MgkTenantSweep -ScriptBlock { param($t) "swept:$($t.TenantName)" }
        $results | Should -HaveCount 2
        $results.Success | Should -Not -Contain $false
        $results[0].Data | Should -Be 'swept:Contoso'
        Should -Invoke -ModuleName MspGraphKit Connect-MgGraph -Times 2 -Exactly
    }

    It 'isolates a failing tenant instead of stopping the sweep' {
        $results = $tenants | Invoke-MgkTenantSweep -ScriptBlock {
            param($t)
            if ($t.TenantName -eq 'Contoso') { throw 'consent revoked' }
            'ok'
        }
        $results | Should -HaveCount 2
        ($results | Where-Object TenantName -eq 'Contoso').Success | Should -BeFalse
        ($results | Where-Object TenantName -eq 'Contoso').Error | Should -Match 'consent revoked'
        ($results | Where-Object TenantName -eq 'Fabrikam').Success | Should -BeTrue
    }

    It 'records connect failures as result rows' {
        Mock -ModuleName MspGraphKit Connect-MgGraph { throw 'AADSTS700027: certificate expired' }
        $results = $tenants | Invoke-MgkTenantSweep -ScriptBlock { 'never reached' } -WarningAction SilentlyContinue
        $results.Success | Should -Not -Contain $true
        $results[0].Error | Should -Match 'AADSTS700027'
    }

    It 'always disconnects, even when the scriptblock throws' {
        $tenants | Invoke-MgkTenantSweep -ScriptBlock { throw 'boom' } -WarningAction SilentlyContinue | Out-Null
        Should -Invoke -ModuleName MspGraphKit Disconnect-MgGraph -Times 2 -Exactly
    }
}

Describe 'New-MgkHtmlReport' {
    It 'renders rows, encodes HTML, and flags failures' {
        $out = Join-Path $TestDrive 'report.html'
        $data = @(
            [pscustomobject]@{ TenantName = 'Contoso'; Success = $true; Detail = 'fine' }
            [pscustomobject]@{ TenantName = 'Fabrikam'; Success = $false; Detail = '<script>alert(1)</script>' }
        )
        $path = $data | New-MgkHtmlReport -Title 'Sweep & Report' -OutFile $out

        $html = Get-Content $path -Raw
        $html | Should -Match 'Sweep &amp; Report'                 # title encoded
        $html | Should -Not -Match '<script>alert'                 # values encoded
        $html | Should -Match "class='crit'"                       # Success=$false flagged
        $html | Should -Match '2 rows · 1 flagged'
    }

    It 'throws on empty input' {
        { @() | New-MgkHtmlReport -Title 't' -OutFile (Join-Path $TestDrive 'x.html') } |
            Should -Throw '*No input objects*'
    }
}

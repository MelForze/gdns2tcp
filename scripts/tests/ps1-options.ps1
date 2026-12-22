# Execute the actual option parser/configuration functions without starting a transfer.
$ErrorActionPreference='Stop'
$source=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '..\gdns2tcp-client.ps1'))
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors|Out-String)}
# Retain script-level initialization, parser and function declarations; omit only final dispatch.
$dispatch=$ast.EndBlock.Statements[-1]
$library=$source.Substring(0,$dispatch.Extent.StartOffset)
function Check-Options([object[]]$Options,[scriptblock]$Verify) {
    & { param($Library,$Options,$Verify)
        . ([scriptblock]::Create($Library)) @Options
        & $Verify
    } $library $Options $Verify
}
Check-Options @('-Domain','example.test','-Mode','Test','-UdpOnly','-NoProgressTimeoutSeconds','7') {
    if(-not $UdpOnly -or $NoProgressTimeoutSeconds -ne 7){throw 'PowerShell options were not applied'}
    Assert-Configuration
}
Check-Options @('--domain=example.test','--test','--udp-only','--no-progress-timeout-seconds=9') {
    if(-not $UdpOnly -or $NoProgressTimeoutSeconds -ne 9){throw 'GNU options were not applied'}
    Assert-Configuration
}
Check-Options @('-Domain','example.test','-Mode','Test') {
    if($NoProgressTimeoutSeconds -ne 60){throw 'No-progress default differs from 60 seconds'}
}
Check-Options @('-Domain','example.test','-Mode','Test','-Tcp','-UdpOnly') {
    $failed=$false
    try { Assert-Configuration } catch { $failed=$_.Exception.Message -match 'Tcp.*UdpOnly|UdpOnly.*Tcp' }
    if(-not $failed){throw 'Conflicting transport flags were accepted'}
}
Write-Output 'PASS actual PS1 parser: PowerShell/GNU options, defaults, transport conflict'

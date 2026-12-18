# Quy tắc nhận định với dữ liệu WMI giả lập theo máy thật NTC-PC09 (18/12/2026):
# IoT Enterprise LTSC kênh Volume:MAK kích hoạt vĩnh viễn, máy lắp ráp ASUS, Office M365 còn bản Grace.
$src = Join-Path $PSScriptRoot '..\NTCOM-LicAudit.ps1'
$t=$null;$e=$null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $src),[ref]$t,[ref]$e)
$a = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$Script:ScanBlock' }, $true) | Select-Object -First 1
. ([scriptblock]::Create($a.Extent.Text))
$Script:Prods = @()
function Get-CimInstance {
    param([Parameter(Position=0)]$ClassName, $Filter, $Namespace)
    switch ($ClassName) {
        'Win32_ComputerSystem' { [pscustomobject]@{ Manufacturer='ASUS'; Model='System Product Name'; PartOfDomain=$false; Domain='WORKGROUP'; TotalPhysicalMemory=64GB; UserName='PC\u' } }
        'Win32_BIOS'           { [pscustomobject]@{ SerialNumber='System Serial Number'; SMBIOSBIOSVersion='0703' } }
        'Win32_BaseBoard'      { [pscustomobject]@{ Manufacturer='ASUSTeK COMPUTER INC.'; Product='ROG MAXIMUS Z890 HERO'; SerialNumber='MB123456789' } }
        'SoftwareLicensingProduct' { $Script:Prods }
        default { $null }
    }
}
$fail = 0; function Check($n, $c) { if ($c) { "đạt  $n" } else { "SAI  $n"; $script:fail++ } }

$Script:Prods = @([pscustomobject]@{ ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'; Name='Windows(R), IoTEnterpriseS edition'; Description='Windows(R) Operating System, VOLUME_MAK channel'; ProductKeyChannel='Volume:MAK'; LicenseStatus=1; GracePeriodRemaining=0; PartialProductKey='CBCKH'; KeyManagementServiceMachine=$null })
$r = @(& $Script:ScanBlock | Where-Object { $_ -and $_.PSObject.Properties['Verdict'] })[0]
$mak = @($r.Findings | Where-Object Method -match 'MAK')
Check 'MAK vĩnh viễn: có mục cần xác minh' ($mak.Count -eq 1 -and $mak[0].Level -eq 'D3')
Check 'MAK: không bị kết luận can thiệp (D1)' (-not @($r.Findings | Where-Object Level -eq 'D1').Count)
Check 'MAK: kết luận Cần xác minh' ($r.Verdict -eq 'CAN_XAC_MINH')
Check 'MAK: nhắc máy WORKGROUP' ($mak[0].Meaning -match 'WORKGROUP')
Check 'máy lắp ráp: model lấy từ bo mạch' ($r.Inventory.Model -match 'ROG MAXIMUS Z890 HERO')
Check 'máy lắp ráp: serial bo mạch' ($r.Inventory.SerialNumber -match 'MB123456789')

$Script:Prods = @([pscustomobject]@{ ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'; Name='Windows(R), Professional edition'; Description='Windows(R) Operating System, VOLUME_KMSCLIENT channel'; ProductKeyChannel='Volume:GVLK'; LicenseStatus=1; GracePeriodRemaining=0; PartialProductKey='T83GX'; KeyManagementServiceMachine=$null })
$r = @(& $Script:ScanBlock | Where-Object { $_ -and $_.PSObject.Properties['Verdict'] })[0]
Check 'GVLK vĩnh viễn: vẫn là D1 (KMS38/TSforge)' (@($r.Findings | Where-Object { $_.Level -eq 'D1' -and $_.Method -match 'vĩnh viễn' }).Count -eq 1)

$Script:Prods = @([pscustomobject]@{ ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'; Name='Windows(R), Professional edition'; Description='Windows(R) Operating System, OEM_DM channel'; ProductKeyChannel='OEM:DM'; LicenseStatus=1; GracePeriodRemaining=0; PartialProductKey='3V66T'; KeyManagementServiceMachine=$null })
$r = @(& $Script:ScanBlock | Where-Object { $_ -and $_.PSObject.Properties['Verdict'] })[0]
Check 'OEM vĩnh viễn: không có dấu hiệu' (@($r.Findings).Count -eq 0 -and $r.Verdict -eq 'KHONG_PHAT_HIEN')
if ($fail) { exit 1 } else { 'TẤT CẢ ĐẠT' }

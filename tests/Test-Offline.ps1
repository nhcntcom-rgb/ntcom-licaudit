# Kiểm offline (chạy được cả trên Linux pwsh): phân loại máy chủ KMS và dựng báo cáo HTML từ dữ liệu giả.
$ErrorActionPreference = 'Stop'
$src = Join-Path $PSScriptRoot '..\NTCOM-LicAudit.ps1'
$t=$null;$e=$null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $src),[ref]$t,[ref]$e)
if ($e.Count) { throw "Lỗi cú pháp: $($e.Count)" }
$want = 'Get-KmsClass','ConvertTo-HtmlText','Get-HtmlHead','Get-HtmlFoot','New-MachineHtml','New-SummaryHtml'
foreach ($fn in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $want -contains $args[0].Name }, $true)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}
# biến danh sách cho Get-KmsClass lấy từ khối quét
foreach ($a in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -match '^\$(PIRATE_KMS|PIRATE_DOMAINS)$' }, $true)) { . ([scriptblock]::Create($a.Extent.Text)) }
foreach ($a in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -match '^\$Script:(ToolName|ToolVersion|VerdictText|LevelText)$' }, $true)) { . ([scriptblock]::Create($a.Extent.Text)) }
$Customer = 'Khách hàng mẫu'

$fail = 0
$cases = @{ 'kms.03k.org'='PIRATE'; 'abc.zpale.com'='PIRATE'; '127.0.0.2'='LOOPBACK'; 'localhost'='LOOPBACK'
            '10.1.2.3'='PRIVATE'; 'kms01'='PRIVATE'; 'kms.corp'='PRIVATE'; '172.20.0.1'='PRIVATE'; '172.40.0.1'='PUBLIC_UNKNOWN'
            'kms.core.windows.net'='AZURE'; 'kms.example.com'='PUBLIC_UNKNOWN'; ''='NONE'; 'kms.03k.org:1688'='PIRATE' }
foreach ($k in $cases.Keys) { $got = Get-KmsClass $k; if ($got -ne $cases[$k]) { "SAI  '$k' -> $got (mong $($cases[$k]))"; $fail++ } }
"KMS: $($cases.Count - $fail)/$($cases.Count) đúng"

$r = [PSCustomObject]@{
    Computer='PC-TEST'; ScannedAt='2026-12-17 22:00:00'; IsAdmin=$true; Verdict='CO_CAN_THIEP'; WindowsActivated=$true; HasBiosOemKey=$true; HtmlFile='PC-TEST.html'
    Inventory=[PSCustomObject]@{ ComputerName='PC-TEST'; Manufacturer='Dell'; Model='Latitude 5440'; SerialNumber='ABC123'; OS='Windows 11 Pro'; DisplayVersion='24H2'; Build='26100.1'; BiosOemKey='XXXXX-XXXXX-XXXXX-XXXXX-ABCDE' }
    Licenses=@([PSCustomObject]@{ Kind='Windows'; Name='Windows(R), Professional edition'; Channel='KMS (GVLK)'; Status='Đã kích hoạt'; KeyLast5='3V66T'; ExpiresOn='2038-01-19'; KmsHost='127.0.0.2' })
    Findings=@([PSCustomObject]@{ Target='Windows'; Method='KMS38'; Level='D1'; Signal='Hạn <tới> 2038'; Location='WMI'; Meaning='x' },
               [PSCustomObject]@{ Target='Office'; Method='Ohook'; Level='D1'; Signal='sppc.dll'; Location='C:\x'; Meaning='y' })
}
$html = New-MachineHtml $r
$checks = @{ 'badge kết luận'=($html -match 'Có dấu vết can thiệp'); 'mã hoá HTML'=($html -match 'H&#7841;n &lt;t&#7899;i&gt;|Hạn &lt;tới&gt;'); 'khuyến nghị OEM'=($html -match 'key OEM trong BIOS'); 'khuyến nghị Office'=($html -match 'Quick Repair'); 'không lộ key đủ'=($html -notmatch '(?<!X)(?!XXXXX)[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}') }
$r2 = $r.PsObject.Copy(); $r2.Computer='PC-2'; $r2.Verdict='KHONG_PHAT_HIEN'; $r2.Findings=@()
$sum = New-SummaryHtml @($r, $r2)
$checks['tổng hợp 2 máy'] = ($sum -match 'Số máy: 2' -and $sum -match 'Không phát hiện can thiệp')
foreach ($k in $checks.Keys) { if (-not $checks[$k]) { "SAI  $k"; $fail++ } }
"HTML: $(@($checks.Values | ? {$_}).Count)/$($checks.Count) đạt"
$html | Out-File (Join-Path ([IO.Path]::GetTempPath()) 'licaudit-sample.html') -Encoding UTF8
if ($fail) { exit 1 } else { 'TẤT CẢ ĐẠT' }

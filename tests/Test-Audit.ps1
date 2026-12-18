# Hồi quy lỗi 18/12/2026: gọi Invoke-Audit không tham số (menu [1]) phải quét MÁY NÀY và ghi JSON + CSV có dữ liệu.
$ErrorActionPreference = 'Stop'
$src = Join-Path $PSScriptRoot '..\NTCOM-LicAudit.ps1'
$t=$null;$e=$null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $src),[ref]$t,[ref]$e)
foreach ($fn in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Invoke-Audit' }, $true)) { . ([scriptblock]::Create($fn.Extent.Text)) }
foreach ($a in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -match '^\$Script:(VerdictText|LevelText)$' }, $true)) { . ([scriptblock]::Create($a.Extent.Text)) }
function Write-Host { }
$env:COMPUTERNAME = 'PC-TEST'
$fail = 0; function Check($n, $c) { if ($c) { "đạt  $n" } else { "SAI  $n"; $script:fail++ } }
$NoHtml = $true
$Script:ScanBlock = { 'rác in ra giữa chừng'; [PSCustomObject]@{ Verdict='KHONG_PHAT_HIEN'; ScannedAt='x'; IsAdmin=$true; WindowsActivated=$true; HasBiosOemKey=$false; Inventory=[PSCustomObject]@{ ComputerName='PC-TEST'; Model='M' }; Licenses=@(); Findings=@() } }
$OutDir = Join-Path ([IO.Path]::GetTempPath()) ("licaudit-audit-" + [guid]::NewGuid().ToString('N').Substring(0,6))
$a = Invoke-Audit
Check 'menu [1]: có 1 kết quả' (@($a.Results).Count -eq 1)
Check 'menu [1]: có JSON máy' (Test-Path (Join-Path $a.RunDir 'PC-TEST.json'))
Check 'menu [1]: CSV có dòng' (@(Import-Csv (Join-Path $a.RunDir 'tong-hop.csv')).Count -eq 1)
Check 'có loi-quet.txt' (Test-Path (Join-Path $a.RunDir 'loi-quet.txt'))
$Script:ScanBlock = { $null }
$b = Invoke-Audit
Check 'khối quét rỗng: vẫn ra báo cáo lỗi' (@($b.Results).Count -eq 1 -and $b.Results[0].Verdict -eq 'LOI_KET_NOI')
Remove-Item $OutDir -Recurse -Force
if ($fail) { exit 1 } else { 'TẤT CẢ ĐẠT' }

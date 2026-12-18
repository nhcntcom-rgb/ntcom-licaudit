# Chạy THẬT khối quét (không giả lập). Trên Linux/macOS các lệnh Windows đều lỗi và bị bỏ qua,
# nhưng khối quét vẫn PHẢI trả về một kết quả có Verdict. Bắt lỗi 18/12/2026: kết quả cuối bị nuốt vì
# @(List[object]) trong hashtable ném "Argument types do not match".
$src = Join-Path $PSScriptRoot '..\NTCOM-LicAudit.ps1'
$t=$null;$e=$null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $src),[ref]$t,[ref]$e)
$a = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$Script:ScanBlock' }, $true) | Select-Object -First 1
. ([scriptblock]::Create($a.Extent.Text))
$Error.Clear()
$r = @(& $Script:ScanBlock | Where-Object { $_ -and $_.PSObject.Properties['Verdict'] })
$fail = 0; function Check($n, $c) { if ($c) { "đạt  $n" } else { "SAI  $n"; $script:fail++ } }
Check 'khối quét trả đúng 1 kết quả' ($r.Count -eq 1)
Check 'có Verdict hợp lệ' ($r.Count -and $r[0].Verdict -in 'CO_CAN_THIEP','NGHI_VAN','CAN_XAC_MINH','KHONG_PHAT_HIEN')
Check 'Findings là mảng' ($r.Count -and $r[0].Findings -is [array])
Check 'không có lỗi "Argument types do not match"' (-not @($Error | Where-Object { "$_" -match 'Argument types do not match' }).Count)
Check 'xuất JSON được' ($r.Count -and [bool]($r[0] | ConvertTo-Json -Depth 6))
if ($fail) { exit 1 } else { 'TẤT CẢ ĐẠT' }

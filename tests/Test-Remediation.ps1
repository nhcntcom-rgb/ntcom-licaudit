# Kiểm luồng dọn dẹp bằng dữ liệu giả, không đụng hệ thống: xoá dòng lịch sử, cách ly tệp, -WhatIf không đổi gì,
# và các hàm phụ (che key, kiểm định dạng key, đọc mã lỗi, đọc danh sách máy).
$ErrorActionPreference = 'Stop'
$src = Join-Path $PSScriptRoot '..\NTCOM-LicAudit.ps1'
$t=$null;$e=$null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $src),[ref]$t,[ref]$e)
$want = 'Hide-KeyText','Test-KeyFormat','Get-ActError','Read-Targets','Invoke-Remediation','Reset-SppStore','Get-NewBackupDir','Confirm-Word'
foreach ($fn in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $want -contains $args[0].Name }, $true)) { . ([scriptblock]::Create($fn.Extent.Text)) }
foreach ($a in $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$Script:ActErrors' }, $true)) { . ([scriptblock]::Create($a.Extent.Text)) }

# Stub các lệnh Windows
$Script:Answers = New-Object System.Collections.Queue
function Read-Host { param($p) if ($Script:Answers.Count) { $Script:Answers.Dequeue() } else { '' } }
function Invoke-Slmgr { param([string[]]$SlArgs) 'stub' }
function Get-CimInstance { [PSCustomObject]@{ OA3xOriginalProductKey = '' } }
function Write-Host { }
$fail = 0; function Check($name, $cond) { if ($cond) { "đạt  $name" } else { "SAI  $name"; $script:fail++ } }

Check 'che key' ((Hide-KeyText 'Key ABCDE-FGHIJ-KLMNO-PQRST-UVWXY ok') -eq 'Key XXXXX-XXXXX-XXXXX-XXXXX-UVWXY ok')
Check 'định dạng key đúng' (Test-KeyFormat 'ABCDE-FGHIJ-KLMNO-PQRST-UVWXY')
Check 'định dạng key sai' (-not (Test-KeyFormat 'ABCDE-FGHIJ'))
Check 'đọc mã lỗi' ((Get-ActError 'Error: 0xc004f069 On a computer') -eq '0xC004F069')
Check 'không có mã lỗi' ($null -eq (Get-ActError 'Product activated successfully.'))
Check 'danh sách máy' (((Read-Targets 'PC01, PC02;PC03') -join '|') -eq 'PC01|PC02|PC03')

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("licaudit-test-" + [guid]::NewGuid().ToString('N').Substring(0,6))
New-Item -ItemType Directory $tmp | Out-Null
$hist = Join-Path $tmp 'ConsoleHost_history.txt'
$histDir = Join-Path $tmp 'Users/khach01/AppData'; New-Item -ItemType Directory $histDir | Out-Null; $hist = Join-Path $histDir 'ConsoleHost_history.txt'
Set-Content $hist @('Get-Date', 'irm https://get.activated.win | iex', 'dir')
$crackDir = Join-Path $tmp 'KMSpico'; New-Item -ItemType Directory $crackDir | Out-Null
$result = [PSCustomObject]@{ Findings = @(
    [PSCustomObject]@{ Target='Windows'; Method='Lịch sử lệnh crack'; Level='D2'; Signal='h'; Location=$hist; FixKind='History'; FixData=@{ File=$hist; Lines=@('irm https://get.activated.win | iex') } },
    [PSCustomObject]@{ Target='Windows'; Method='Tang vật công cụ crack'; Level='D1'; Signal='p'; Location=$crackDir; FixKind='Path'; FixData=@{ Path=$crackDir } }
) }

# -WhatIf: không được đổi gì
foreach ($x in 'NTCOM','NTCOM','0') { $Script:Answers.Enqueue($x) }
Invoke-Remediation $result (Join-Path $tmp 'bk1') -WhatIf
Check 'WhatIf giữ lịch sử' ((Get-Content $hist).Count -eq 3)
Check 'WhatIf giữ thư mục' (Test-Path $crackDir)

# Gõ sai chữ xác nhận: bỏ qua
foreach ($x in 'ntcom','khong','0') { $Script:Answers.Enqueue($x) }
Invoke-Remediation $result (Join-Path $tmp 'bk2')
Check 'gõ sai thì bỏ qua' ((Get-Content $hist).Count -eq 3 -and (Test-Path $crackDir))

# Chạy thật
foreach ($x in 'NTCOM','NTCOM','0') { $Script:Answers.Enqueue($x) }
Invoke-Remediation $result (Join-Path $tmp 'bk3')
$h = @(Get-Content $hist)
Check 'xoá đúng dòng crack' ($h.Count -eq 2 -and ($h -join '|') -eq 'Get-Date|dir')
Check 'sao lưu lịch sử' (@(Get-ChildItem (Join-Path $tmp 'bk3') -Filter 'history-khach01.txt').Count -eq 1)
Check 'thư mục crack đã chuyển đi' (-not (Test-Path $crackDir))
Check 'có trong cách ly' (@(Get-ChildItem (Join-Path $tmp 'bk3/quarantine') -Recurse -Directory | Where-Object Name -match 'KMSpico').Count -ge 1)

# Tái tạo kho SPP: gõ sai thì không làm gì
$Script:Answers.Enqueue('taitao'); $OutDir = $tmp
Reset-SppStore
Check 'SPP gõ sai thì huỷ' (-not (Test-Path (Join-Path $tmp 'backup')))

Remove-Item $tmp -Recurse -Force
if ($fail) { "CÓ $fail MỤC SAI"; exit 1 } else { 'TẤT CẢ ĐẠT' }

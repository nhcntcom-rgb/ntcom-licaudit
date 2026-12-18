# =============================================================================
#  NTCOM LicAudit - bộ nạp chạy nhanh
#    irm https://raw.githubusercontent.com/nhcntcom-rgb/ntcom-licaudit/main/install.ps1 | iex
#
#  Bộ nạp KHÔNG chạy mã tải về trực tiếp trong bộ nhớ. Nó:
#    1. Tải NTCOM-LicAudit.ps1 theo đúng thẻ phiên bản cố định ($Ver), không lấy nhánh main.
#    2. So mã băm SHA-256 với giá trị ghi sẵn bên dưới; lệch một byte là dừng, không chạy.
#    3. Lưu tệp vào %TEMP%, rồi chạy TỆP ĐÓ (kể cả khi nâng quyền Administrator),
#       nên thứ được chạy với quyền Admin đúng là thứ vừa được kiểm mã băm, không tải lại lần hai.
#  Muốn tự kiểm tra trước: tải tệp theo thẻ $Ver, chạy Get-FileHash và so với $Sha256.
# =============================================================================
& {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$ToolArgs)

    $Ver    = 'v1.1.2'
    $Sha256 = '0E3492C30E1243A3C594B9CEAECC39BEF5B2A141A19DEE38A0F795B9987DB8A7'
    $Repo   = 'nhcntcom-rgb/ntcom-licaudit'
    $Url    = "https://raw.githubusercontent.com/$Repo/$Ver/NTCOM-LicAudit.ps1"

    $ErrorActionPreference = 'Stop'
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}

    Write-Host ''
    Write-Host "  NTCOM LicAudit $Ver - Công ty TNHH NTCOM" -ForegroundColor Cyan
    Write-Host "  Nguồn: https://github.com/$Repo" -ForegroundColor DarkGray

    $dir  = Join-Path ([IO.Path]::GetTempPath()) 'NTCOM-LicAudit'
    $file = Join-Path $dir "NTCOM-LicAudit-$Ver.ps1"
    New-Item -ItemType Directory -Path $dir -Force | Out-Null

    try {
        Write-Host '  Đang tải ...'
        Invoke-WebRequest -Uri $Url -OutFile $file -UseBasicParsing
    } catch {
        Write-Host "  Không tải được công cụ: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "  Kiểm tra mạng, hoặc tải tay: $Url" -ForegroundColor Yellow
        return
    }

    $got = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    if ($got -ne $Sha256) {
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
        Write-Host '  DỪNG: mã băm tệp tải về KHÔNG khớp, có thể tệp đã bị sửa trên đường truyền hoặc trên máy chủ.' -ForegroundColor Red
        Write-Host "    Mong đợi: $Sha256" -ForegroundColor Red
        Write-Host "    Nhận được: $got" -ForegroundColor Red
        return
    }
    Write-Host "  Mã băm SHA-256 khớp: $got" -ForegroundColor Green

    if ($IsLinux -or $IsMacOS) { Write-Host '  Công cụ chỉ chạy trên Windows.' -ForegroundColor Yellow; return }

    $sig = Get-AuthenticodeSignature -FilePath $file
    if ($sig.Status -eq 'Valid') { Write-Host "  Chữ ký số: $($sig.SignerCertificate.Subject)" -ForegroundColor Green }

    if ($env:NTCOM_LICAUDIT_DRYRUN -eq '1') { Write-Host "  Chế độ thử: đã tải và kiểm xong, không chạy. Tệp: $file"; return }

    $env:NTCOM_LICAUDIT_LOADER = '1'   # script chính khỏi in lại dòng tiêu đề
    $quoted = @($ToolArgs | Where-Object { $_ } | ForEach-Object { if ($_ -match '\s') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $exe = (Get-Process -Id $PID).Path
    if (-not $exe -or $exe -notmatch '(?i)(powershell|pwsh)\.exe$') { $exe = 'powershell.exe' }

    if ($isAdmin) {
        & $exe -NoProfile -ExecutionPolicy Bypass -File $file @ToolArgs
    } else {
        Write-Host '  Cần quyền Administrator: Windows sẽ hỏi xác nhận (UAC), công cụ mở trong cửa sổ mới.' -ForegroundColor Yellow
        try {
            Start-Process -FilePath $exe -Verb RunAs -WorkingDirectory ([Environment]::GetFolderPath('Desktop')) `
                -ArgumentList "-NoProfile -ExecutionPolicy Bypass -NoExit -File `"$file`" $quoted"
        } catch {
            Write-Host '  Không nâng quyền được (đã bấm No ở UAC?). Chạy lại trong cửa sổ PowerShell mở bằng Run as Administrator.' -ForegroundColor Red
        }
    }
} @args

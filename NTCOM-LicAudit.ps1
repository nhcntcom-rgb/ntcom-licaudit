<#
.SYNOPSIS
    NTCOM LicAudit - rà soát bản quyền Windows / Office, kiểm kê máy, xuất báo cáo cho khách hàng.

.DESCRIPTION
    Công cụ của Công ty TNHH NTCOM. Mặc định CHỈ ĐỌC: không ghi, không xoá, không gửi dữ liệu ra mạng.
    - Phát hiện dấu vết kích hoạt trái phép: KMS lậu, KMS cục bộ (cổng 1688), KMS38, TSforge,
      Ohook (Office), tệp hosts chặn máy chủ Microsoft, tác vụ/service/thư mục công cụ crack,
      tệp cấp phép hệ thống mất chữ ký, ngoại lệ và lịch sử Defender, lịch sử lệnh PowerShell.
    - Kiểm kê: hãng, model, serial, CPU, RAM, ổ đĩa, phiên bản Windows, kênh giấy phép,
      key OEM trong BIOS (che), danh sách Office và kênh giấy phép, phần mềm crack đã cài.
    - Báo cáo HTML (giao khách), JSON, CSV; quét nhiều máy qua WinRM và gộp bảng tổng hợp.
    - Xử lý (máy cục bộ): dọn dấu vết, khôi phục OSPPC.DLL, xoá dòng lịch sử crack, tái tạo kho SPP,
      kích hoạt Windows/Office bằng key hợp pháp, đổi phiên bản bằng changepk, hạ về Home.
      Mọi thao tác ghi đều sao lưu trước và bắt gõ chữ xác nhận.

    Kết quả chỉ cho biết "có hay không dấu vết can thiệp kỹ thuật", không khẳng định bản quyền hợp pháp.
    Kết luận cuối cùng do người có thẩm quyền đối chiếu chứng từ mua bán.

.EXAMPLE
    .\NTCOM-LicAudit.ps1
    Quét máy này, lưu báo cáo HTML/JSON vào thư mục .\NTCOM-LicAudit-Reports

.EXAMPLE
    .\NTCOM-LicAudit.ps1 -ComputerName PC01,PC02 -Credential (Get-Credential)
    Quét nhiều máy qua WinRM, xuất báo cáo từng máy và bảng tổng hợp CSV + HTML.

.EXAMPLE
    .\NTCOM-LicAudit.ps1
    Chạy không tham số trong cửa sổ PowerShell: mở menu tương tác.

.EXAMPLE
    .\NTCOM-LicAudit.ps1 -Fix
    Quét, dọn từng nhóm dấu vết, tái tạo kho SPP nếu có KMS38/TSforge, rồi kích hoạt lại hợp lệ (cần Administrator).

.EXAMPLE
    .\NTCOM-LicAudit.ps1 -ActivateWindowsKey XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
    Kích hoạt Windows bằng key; key lệch phiên bản thì đề nghị đổi phiên bản (changepk) hoặc hạ về Home.

.NOTES
    Phần danh sách dấu hiệu (máy chủ KMS lậu, tên công cụ crack, ngưỡng KMS38/TSforge/Ohook) tham khảo
    dự án WinLicCheck của tiennn.ict (https://github.com/tiennnict/license.info.vn, Apache-2.0).
    Xem NOTICE. Mã nguồn công cụ này do NTCOM viết lại.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string[]]$ComputerName,
    [string]$ComputerListFile,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$OutDir = '',
    [string]$Customer = '',
    [switch]$Fix,
    [switch]$Menu,
    [switch]$Scan,
    [string]$ActivateWindowsKey,
    [string]$ActivateOfficeKey,
    [switch]$ResetSppStore,
    [switch]$NoHtml,
    [switch]$PassThru
)

$Script:ToolName    = 'NTCOM LicAudit'
$Script:ToolVersion = '1.1.4'

# =============================================================================
#  KHỐI QUÉT - tự chứa để chạy được cả cục bộ lẫn từ xa (Invoke-Command)
# =============================================================================
$Script:ScanBlock = {
    $ErrorActionPreference = 'SilentlyContinue'
    $WIN_APPID = '55c92734-d682-4d71-983e-d6ec3f16059f'
    $OFF_APPID = '0ff1ce15-a989-479d-af46-f275c6370663'

    $findings = New-Object System.Collections.Generic.List[object]
    function Add-Finding {
        param([string]$Target, [string]$Method, [ValidateSet('D1','D2','D3')][string]$Level,
              [string]$Signal, [string]$Location, [string]$Meaning, [string]$FixKind = '', [hashtable]$FixData = @{})
        $findings.Add([PSCustomObject]@{
            Target = $Target; Method = $Method; Level = $Level; Signal = $Signal
            Location = $Location; Meaning = $Meaning; FixKind = $FixKind; FixData = $FixData
        })
    }

    function Hide-Key([string]$k) {
        if ([string]::IsNullOrWhiteSpace($k)) { return '' }
        $k = $k.Trim()
        if ($k.Length -le 5) { return $k }
        return ('XXXXX-XXXXX-XXXXX-XXXXX-' + $k.Substring($k.Length - 5))
    }

    # ---------- Danh sách dấu hiệu ----------
    $PIRATE_KMS = @(
        'kms.loli.beer','kms.lolico.moe','kms.03k.org','kms.digiboy.ir','kms.chinancce.com',
        'hq1.chinancce.com','kms.cnlic.com','kms.shuax.com','kms.dwhd.org','kms.luody.info',
        'kms.lotro.cc','www.zgbs.cc','cy2617.jios.org','xykz.f3322.org','vhk.3322.org',
        'kms.srv.crsoo.com','kms.cangshui.net','kms.library.hk','kms.v0v.bid','kms.jm33.me',
        'nb.shenqw.win','kms.izetn.cn','kms.cin.ink','kms.ijio.net','fourdeltaone.net',
        'kms.iaini.net','kms.51it.wang','key.17108.com','kms.ddns.net','franklv.ddns.net',
        'windows.kms.app','kms.ddz.red','kms.mogeko.me','k.zpale.com','m.zpale.com','mvg.zpale.com',
        'amrice.top','kensol263.imwork.net','kms789.com','dimanyakms.sytes.net','kms.ymgblog.com',
        'kms.bige0.com','kms.cz9.cn','kms.ddddg.cn','kms.zhuxiaole.org','kms.moeclub.org',
        'zh.us.to','noair.strangled.net','kms7.msguides.com','kms8.msguides.com','kms9.msguides.com',
        'kms.msguides.com','mhd.kmdns.net','kms.didichuxing.com','kms.guowaifuli.com','kms.aglc.cc',
        'kms.landiannews.com','kms.xspace.in','winkms.tk','kms.crackmywpa.com','rss.vicp.net',
        'heu168.6655.la','win81.no-ip.org','whwebsolution.no-ip.org','theflightsims.com'
    )
    $PIRATE_DOMAINS = @('zpale.com','chinancce.com','msguides.com','03k.org','digiboy.ir','crsoo.com',
        'loli.beer','lolico.moe','kmdns.net','f3322.org','3322.org','6655.la','imwork.net','jios.org','vicp.net')
    $CRACK_NAMES = 'KMSpico|KMSAuto|AutoKMS|AutoPico|AutoRearm|KMS_VL_ALL|KMSELDI|KMService|WinKSO|KMSSS|KMSEmulator|vlmcsd|Activation-Renewal|SppExtComObjHook|Re-Loader|AAct|KMSguard|Microsoft Toolkit|HEU KMS|MAS_AIO|Ohook'
    $CRACK_SERVICES = @('KMSpico','KMService','WinKSO','KMSELDI','KMS_VL_ALL','KMSAuto','AutoKMS',
        'KMSSS','KMSEmulator','vlmcsd','Activation-Renewal','SppExtComObjHook')
    $ACT_DOMAINS = 'activation\.sls\.microsoft\.com|validation\.sls\.microsoft\.com|licensing\.mp\.microsoft\.com|login\.live\.com|sls\.microsoft\.com|activation-v2\.sls|purchase\.mp\.microsoft\.com|ols\.officeapps\.live\.com|licensing\.md\.mp\.microsoft\.com'

    function Get-KmsClass([string]$h) {
        if ([string]::IsNullOrWhiteSpace($h)) { return 'NONE' }
        $n = $h.Trim().Trim('"').ToLower() -replace ':\d+$',''
        if ($PIRATE_KMS -contains $n) { return 'PIRATE' }
        foreach ($d in $PIRATE_DOMAINS) { if ($n -eq $d -or $n.EndsWith(".$d")) { return 'PIRATE' } }
        if ($n -match '^(127\.|localhost$|::1$|0\.0\.0\.0$)') { return 'LOOPBACK' }
        if ($n -eq 'kms.core.windows.net' -or $n -eq 'azkms.core.windows.net') { return 'AZURE' }
        if ($n -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)' -or $n -notmatch '\.' -or $n -match '\.(local|lan|corp|internal)$') { return 'PRIVATE' }
        return 'PUBLIC_UNKNOWN'
    }

    function Add-KmsFinding([string]$Target, [string]$kms, [string]$where, [hashtable]$fixData) {
        switch (Get-KmsClass $kms) {
            'PIRATE'   { Add-Finding $Target 'KMS lậu' D1 "Máy chủ KMS nằm trong danh sách KMS lậu: $kms" $where 'Kích hoạt qua máy chủ KMS công cộng trái phép.' 'KmsConfig' $fixData }
            'LOOPBACK' { Add-Finding $Target 'KMS cục bộ' D1 "Máy chủ KMS trỏ về chính máy: $kms" $where 'Giả lập KMS chạy trên máy (KMSpico, KMSAuto, MAS...).' 'KmsConfig' $fixData }
            'PUBLIC_UNKNOWN' { Add-Finding $Target 'KMS công cộng lạ' D2 "Máy chủ KMS ngoài Internet: $kms" $where 'Doanh nghiệp hợp lệ hiếm khi dùng KMS công cộng. Cần đối chiếu.' 'KmsConfig' $fixData }
            'AZURE'    { Add-Finding $Target 'KMS Azure' D3 "Máy chủ KMS = $kms" $where 'Chỉ hợp lệ trên máy ảo Azure.' }
            'PRIVATE'  { Add-Finding $Target 'KMS nội bộ' D3 "Máy chủ KMS nội bộ: $kms" $where 'Phù hợp KMS doanh nghiệp. Xác nhận với CNTT của đơn vị.' }
        }
    }

    # ---------- Kiểm kê máy ----------
    $PLACEHOLDER = '^\s*$|System Product Name|System Serial Number|System manufacturer|To be filled|Default string|O\.E\.M\.|Not Applicable|^0+$'
    $bb   = Get-CimInstance Win32_BaseBoard
    $cs   = Get-CimInstance Win32_ComputerSystem
    $bios = Get-CimInstance Win32_BIOS
    $os   = Get-CimInstance Win32_OperatingSystem
    $cpu  = Get-CimInstance Win32_Processor | Select-Object -First 1
    $cv   = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $disks = @(Get-CimInstance Win32_DiskDrive | ForEach-Object { '{0} ({1} GB)' -f $_.Model.Trim(), [math]::Round($_.Size / 1GB) })
    $sls  = Get-CimInstance SoftwareLicensingService
    $oemKey = "$($sls.OA3xOriginalProductKey)"
    $oemDesc = "$($sls.OA3xOriginalProductKeyDescription)"
    $tpm = $null; try { $tpm = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm } catch {}
    $secureBoot = $null; try { $secureBoot = Confirm-SecureBootUEFI -ErrorAction Stop } catch {}

    $inventory = [PSCustomObject]@{
        ComputerName  = $env:COMPUTERNAME
        Domain        = $cs.Domain
        Manufacturer  = $(if ("$($cs.Manufacturer)" -match $PLACEHOLDER -and $bb) { "$($bb.Manufacturer)" } else { $cs.Manufacturer })
        Model         = $(if ("$($cs.Model)" -match $PLACEHOLDER -and $bb) { "Bo mạch $($bb.Product) (máy lắp ráp)" } else { $cs.Model })
        SerialNumber  = $(if ("$($bios.SerialNumber)" -match $PLACEHOLDER -and $bb -and "$($bb.SerialNumber)" -notmatch $PLACEHOLDER) { "$($bb.SerialNumber) (serial bo mạch)" } else { $bios.SerialNumber })
        BiosVersion   = $bios.SMBIOSBIOSVersion
        CPU           = "$($cpu.Name)".Trim()
        RamGB         = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
        Disks         = ($disks -join '; ')
        OS            = $os.Caption
        DisplayVersion= "$($cv.DisplayVersion)"
        EditionID     = "$($cv.EditionID)"
        Build         = "$($os.BuildNumber).$($cv.UBR)"
        InstallDate   = $(if ($os.InstallDate) { $os.InstallDate.ToString('yyyy-MM-dd') } else { '' })
        TPM           = $(if ($tpm) { "$($tpm.SpecVersion)".Split(',')[0] } else { 'không có/không đọc được' })
        SecureBoot    = $(if ($secureBoot -eq $true) { 'Bật' } elseif ($secureBoot -eq $false) { 'Tắt' } else { 'không rõ' })
        BiosOemKey    = $(if ($oemKey) { Hide-Key $oemKey } else { 'không có' })
        BiosOemEdition= $oemDesc
        LoggedOnUser  = $cs.UserName
    }

    # ---------- Giấy phép Windows / Office ----------
    $prods = @(Get-CimInstance SoftwareLicensingProduct -Filter 'PartialProductKey IS NOT NULL')
    $winProds = @($prods | Where-Object { $_.ApplicationID -eq $WIN_APPID })
    $offProds = @($prods | Where-Object { $_.ApplicationID -eq $OFF_APPID })
    $off14 = @(); try { $off14 = @(Get-CimInstance OfficeSoftwareProtectionProduct -Filter 'PartialProductKey IS NOT NULL') } catch {}

    $statusText = @{ 0='Chưa cấp phép'; 1='Đã kích hoạt'; 2='Ân hạn OOB'; 3='Ân hạn OOT'; 4='Ân hạn không chính hãng'; 5='Thông báo'; 6='Ân hạn mở rộng' }
    function Get-Channel($p) {
        $d = "$($p.Description) $($p.ProductKeyChannel)"
        if ($d -match 'VOLUME_KMSCLIENT|GVLK') { return 'KMS (GVLK)' }
        if ($d -match 'VOLUME_MAK|MAK') { return 'MAK' }
        if ($d -match 'OEM') { return 'OEM' }
        if ($d -match 'RETAIL|Retail') { return 'Retail' }
        if ($d -match 'TIMEBASED|Subscription') { return 'Thuê bao' }
        return "$($p.ProductKeyChannel)"
    }
    function Convert-Product($p, [string]$kind) {
        $exp = ''
        if ($p.LicenseStatus -eq 1 -and $p.GracePeriodRemaining -gt 0) { $exp = (Get-Date).AddMinutes([double]$p.GracePeriodRemaining).ToString('yyyy-MM-dd') }
        [PSCustomObject]@{
            Kind = $kind; Name = $p.Name; Channel = (Get-Channel $p)
            Status = $statusText[[int]$p.LicenseStatus]; KeyLast5 = $p.PartialProductKey
            ExpiresOn = $exp; KmsHost = "$($p.KeyManagementServiceMachine)"
        }
    }
    $licenses = @()
    $licenses += $winProds | ForEach-Object { Convert-Product $_ 'Windows' }
    $m365Early = $false
    foreach ($s0 in @(Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        if (Test-Path (Join-Path $s0.PSPath 'Software\Microsoft\Office\16.0\Common\Licensing\LicensingNext')) { $m365Early = $true }
    }
    $licenses += $offProds | ForEach-Object {
        $row = Convert-Product $_ 'Office'
        if ("$($_.Name)" -match '_Grace' -and $m365Early) { $row.Status = "$($row.Status) - giấy phép tạm, bản quyền thật là tài khoản Microsoft 365"; $row.Channel = 'Grace (tạm)' }
        $row
    }
    $licenses += $off14    | ForEach-Object { Convert-Product $_ 'Office 2010' }

    # Microsoft 365 (giấy phép đăng nhập tài khoản, không hiện trong WMI)
    $m365 = $false
    foreach ($s in @(Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
        if (Test-Path (Join-Path $s.PSPath 'Software\Microsoft\Office\16.0\Common\Licensing\LicensingNext')) { $m365 = $true }
    }
    $c2r = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration'
    if ($c2r) {
        $licenses += [PSCustomObject]@{
            Kind = 'Office C2R'; Name = "$($c2r.ProductReleaseIds)"; Channel = $(if ($m365) { 'Microsoft 365 (tài khoản)' } else { 'Click-to-Run' })
            Status = "Phiên bản $($c2r.VersionToReport)"; KeyLast5 = ''; ExpiresOn = ''; KmsHost = ''
        }
    }

    # ---------- Phát hiện: Windows / Office qua WMI ----------
    foreach ($grp in @(@{T='Windows'; P=$winProds}, @{T='Office'; P=($offProds + $off14)})) {
        foreach ($p in $grp.P) {
            if ($p.KeyManagementServiceMachine) {
                Add-KmsFinding $grp.T "$($p.KeyManagementServiceMachine)" "WMI $($p.Name)" @{ Scope = $grp.T }
            }
            $isVol = ("$($p.Description)" -match 'VOLUME_KMSCLIENT') -or ("$($p.ProductKeyChannel)" -match 'GVLK')
            if ($p.LicenseStatus -eq 1) {
                if ("$($p.Description)" -match 'phone|Telephone') {
                    Add-Finding $grp.T 'TSforge (ZeroCID)' D2 'Báo kích hoạt qua điện thoại' "WMI $($p.Name)" 'Dấu hiệu đặc trưng của ZeroCID nếu không có quy trình kích hoạt điện thoại thật.'
                }
                if ($p.GracePeriodRemaining -gt 0) {
                    $exp = (Get-Date).AddMinutes([double]$p.GracePeriodRemaining)
                    $days = [int]($exp - (Get-Date)).TotalDays
                    if ($exp.Year -ge 2100) { Add-Finding $grp.T 'TSforge (KMS4k)' D1 "Hạn kích hoạt tới năm $($exp.Year)" "WMI $($p.Name)" 'Không có cơ chế hợp pháp nào tạo ra hạn này.' 'KmsConfig' @{ Scope = $grp.T } }
                    elseif ($exp.Year -ge 2037) { Add-Finding $grp.T 'KMS38' D1 "Hạn kích hoạt tới $($exp.ToString('yyyy-MM-dd'))" "WMI $($p.Name)" 'KMS38 kéo hạn tới 2038, không phải cấp phép hợp pháp.' 'KmsConfig' @{ Scope = $grp.T } }
                    elseif ($isVol -and $days -gt 181) { Add-Finding $grp.T 'KMS bất thường' D1 "Kênh Volume nhưng còn $days ngày (KMS thật tối đa 180)" "WMI $($p.Name)" 'Thời hạn vượt chu kỳ KMS, dấu hiệu giả mạo.' }
                }
                elseif ($isVol) { Add-Finding $grp.T 'KMS vĩnh viễn' D1 'Kênh Volume (GVLK) nhưng kích hoạt vĩnh viễn' "WMI $($p.Name)" 'KMS hợp lệ luôn có đếm ngược 180 ngày.' }
                if ("$($p.Description) $($p.ProductKeyChannel)" -match 'VOLUME_MAK|MAK') {
                    $wg = $(if ("$($cs.PartOfDomain)" -eq 'False') { ' Máy không vào domain (WORKGROUP), cần hỏi rõ nguồn key.' } else { '' })
                    Add-Finding $grp.T 'Kích hoạt MAK (cần xác minh nguồn key)' D3 "Kênh Volume:MAK, kích hoạt vĩnh viễn, key ...$($p.PartialProductKey)" "WMI $($p.Name)" ("MAK hợp lệ khi đơn vị có hợp đồng Volume Licensing (VLSC/CSP) và kích hoạt vĩnh viễn là bình thường. Key MAK rò rỉ trên mạng và TSforge (ZeroCID) cũng cho kết quả giống hệt, công cụ không phân biệt được; đối chiếu key ...$($p.PartialProductKey) với hợp đồng." + $wg)
                }
            }
        }
    }

    # KMS trong registry SPP và OSPP
    $sppKeys = @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform',
                 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\SoftwareProtectionPlatform',
                 'HKLM:\SOFTWARE\Microsoft\OfficeSoftwareProtectionPlatform',
                 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\OfficeSoftwareProtectionPlatform')
    foreach ($root in $sppKeys) {
        if (-not (Test-Path $root)) { continue }
        $keys = @($root) + @(Get-ChildItem $root -Recurse | ForEach-Object { $_.PSPath })
        foreach ($k in $keys) {
            $kms = (Get-ItemProperty -Path $k -Name KeyManagementServiceName).KeyManagementServiceName
            if (-not $kms) { continue }
            $t = $(if ($k -match 'Office' -or $k -match $OFF_APPID) { 'Office' } else { 'Windows' })
            Add-KmsFinding $t "$kms" ("Registry " + ($k -replace '^.*::','')) @{ Scope = $t; RegKey = $k }
        }
    }

    # Cổng 1688 nghe cục bộ
    foreach ($c in @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -eq 1688 })) {
        $proc = Get-Process -Id $c.OwningProcess
        $sig = $null; if ($proc.Path) { $sig = Get-AuthenticodeSignature -FilePath $proc.Path }
        $ms = $sig -and $sig.Status -eq 'Valid' -and "$($sig.SignerCertificate.Subject)" -match 'Microsoft'
        if ($ms -and $proc.Name -match 'sppsvc|svchost') {
            Add-Finding 'Windows' 'Máy là KMS host' D3 'Cổng 1688 do dịch vụ Microsoft mở' "TCP 1688 <- $($proc.Name)" 'Có thể là KMS host hợp lệ của đơn vị. Xác nhận với CNTT.'
        } else {
            Add-Finding 'Windows' 'KMS cục bộ đang chạy' D1 "Cổng 1688 do tiến trình không có chữ ký Microsoft mở: $($proc.Name)" "TCP 1688 <- $($proc.Path)" 'Giả lập KMS đang hoạt động.' 'Process' @{ Pid = $c.OwningProcess; Path = $proc.Path }
        }
    }

    # Thư mục, tệp công cụ crack
    $pf = $env:ProgramFiles; $pf86 = ${env:ProgramFiles(x86)}; $pd = $env:ProgramData; $win = $env:SystemRoot
    $artifacts = @("$win\AutoKMS","$win\AutoRearm","$win\AutoPico","$win\KMS","$pf\KMSpico","$pf86\KMSpico","$pd\KMSpico",
        "$pf\KMSAuto Net","$pf86\KMSAuto Net","$pf\KMSAuto","$pd\KMSAutoS","$pf\AAct","$pf86\AAct",
        "$pf\Activation-Renewal","$pd\Activation-Renewal","$win\System32\KMSELDI.exe",
        "$win\System32\SppExtComObjHook.dll","$win\System32\SppExtComObj.exe.bak")
    foreach ($a in $artifacts) {
        if ($a -and (Test-Path -LiteralPath $a)) { Add-Finding 'Windows' 'Tang vật công cụ crack' D1 "Tồn tại $(Split-Path $a -Leaf)" $a 'Thư mục/tệp do công cụ kích hoạt trái phép tạo ra.' 'Path' @{ Path = $a } }
    }
    foreach ($n in $CRACK_SERVICES) {
        $svc = Get-Service -Name $n
        if ($svc) { Add-Finding 'Windows' 'Service crack' D1 "Service $n ($($svc.Status))" "Services\$n" 'Service chạy ngầm để kích hoạt lại định kỳ.' 'Service' @{ Name = $n } }
    }
    foreach ($p in @(Get-Process | Where-Object { $_.Name -match "^($CRACK_NAMES)" })) {
        Add-Finding 'Windows' 'Tiến trình crack' D2 "Đang chạy: $($p.Name)" "PID $($p.Id) $($p.Path)" 'Công cụ kích hoạt đang hoạt động lúc quét.' 'Process' @{ Pid = $p.Id; Path = $p.Path }
    }
    foreach ($t in @(Get-ScheduledTask)) {
        $acts = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' | '
        $sysPath = "$($t.TaskPath)" -match '^\\Microsoft\\'
        if ((("$($t.TaskName)" -match $CRACK_NAMES) -and -not $sysPath) -or ($acts -match $CRACK_NAMES)) {
            Add-Finding 'Windows' 'Tác vụ định kỳ crack' D2 "Task $($t.TaskPath)$($t.TaskName)" $acts 'Tác vụ tự gia hạn kích hoạt.' 'Task' @{ TaskPath = "$($t.TaskPath)"; TaskName = "$($t.TaskName)" }
        }
    }

    # Phần mềm crack đã cài (Apps & features)
    $software = @()
    foreach ($u in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') {
        $software += @(Get-ItemProperty $u | Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion, Publisher)
    }
    foreach ($s in @($software | Where-Object { $_.DisplayName -match $CRACK_NAMES })) {
        Add-Finding 'Windows' 'Phần mềm crack đã cài' D1 "Apps & features: $($s.DisplayName)" 'Uninstall registry' 'Công cụ kích hoạt trái phép được cài như phần mềm thường.'
    }

    # Tệp cấp phép hệ thống mất chữ ký Microsoft
    foreach ($f in 'sppc.dll','sppcext.dll','sppobjs.dll','sppsvc.exe','slc.dll','SppExtComObj.exe','clipc.dll','ClipSVC.dll') {
        $path = Join-Path "$win\System32" $f
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $sig = Get-AuthenticodeSignature -FilePath $path
        if ($sig -and $sig.Status -ne 'Valid') { Add-Finding 'Windows' 'Vá tệp hệ thống' D1 "$f không có chữ ký Microsoft hợp lệ ($($sig.Status))" $path 'Tệp cấp phép bị thay để bỏ kiểm tra bản quyền. Chạy sfc /scannow.' }
    }

    # Ohook cho Office
    $vfs = @()
    if ($c2r.InstallationPath) { $vfs += "$($c2r.InstallationPath)\root\vfs\System", "$($c2r.InstallationPath)\root\vfs\SystemX86" }
    foreach ($base in @($pf, $pf86)) { foreach ($v in '14','15','16') { if ($base) { $vfs += "$base\Microsoft Office\Office$v" } } }
    foreach ($d in $vfs) {
        foreach ($dll in @(Get-ChildItem -LiteralPath $d -Filter 'sppc*.dll' -Force)) {
            Add-Finding 'Office' 'Ohook' D1 "Có $($dll.Name) trong thư mục Office" $dll.FullName 'DLL hook luôn trả về "đã kích hoạt". Microsoft không đặt tệp này ở đây.' 'Path' @{ Path = $dll.FullName }
        }
    }
    foreach ($base in @($env:CommonProgramFiles, ${env:CommonProgramFiles(x86)})) {
        if (-not $base) { continue }
        $shared = "$base\Microsoft Shared\OfficeSoftwareProtectionPlatform"
        if (Test-Path "$shared\sppcs.dll") { Add-Finding 'Office' 'Ohook' D1 'Có sppcs.dll (OSPPC.DLL gốc bị đổi tên)' "$shared\sppcs.dll" 'Ohook thay OSPPC.DLL bằng DLL hook.' 'OhookShared' @{ Dir = $shared } }
        $o = Get-Item "$shared\OSPPC.DLL" -Force
        if ($o -and $o.Length -lt 100KB) { Add-Finding 'Office' 'Ohook' D1 "OSPPC.DLL nhỏ bất thường ($($o.Length) byte)" $o.FullName 'Bản gốc luôn từ 100 KB trở lên.' 'OhookShared' @{ Dir = $shared } }
    }

    # Office: chuyển bản Retail sang Volume để kích hoạt KMS
    if ($c2r) {
        $pids = "$($c2r.ProductReleaseIds)"
        $volLic = @($offProds | Where-Object { "$($_.Description)" -match 'VOLUME_KMSCLIENT' -or "$($_.Name)" -match 'VL_KMS_Client' -or "$($_.ProductKeyChannel)" -match 'Volume' })
        if ($pids -match 'Mondo.*Volume') {
            Add-Finding 'Office' 'Chuyển Retail sang Volume' D2 "ProductReleaseIds chứa Mondo Volume: $pids" 'HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration' 'Microsoft không bán Mondo cho khách cuối; gần như luôn do chuyển đổi để kích hoạt KMS.'
        } elseif ($pids -match 'Volume') {
            Add-Finding 'Office' 'Office bản Volume (cần xác minh)' D3 "ProductReleaseIds: $pids" 'HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration' 'Hợp lệ nếu đơn vị có hợp đồng Volume License; đối chiếu chứng từ.'
        }
        if ($pids -and $volLic.Count -and $pids -notmatch 'Volume') {
            Add-Finding 'Office' 'Chuyển Retail sang Volume' D2 "Gói cài Retail ($pids) nhưng giấy phép là Volume: $(($volLic | ForEach-Object { $_.Name }) -join '; ')" 'ClickToRun + WMI' 'Không có đường chuyển hợp lệ từ gói Retail C2R sang giấy phép Volume.'
        }
        foreach ($prop in $c2r.PSObject.Properties) {
            if ($prop.Name -match '^(.+Volume)\.OSPPReady$' -and $pids -and $pids -notmatch [regex]::Escape($Matches[1])) {
                Add-Finding 'Office' 'Dấu vết nạp giấy phép Volume' D3 "Có cờ $($prop.Name) nhưng gói cài không phải $($Matches[1])" 'HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration' 'Bộ giấy phép Volume từng được nạp vào bản cài Retail.'
            }
        }
    }

    # Kho giấy phép SPP bị sửa sau ngày cài, không gần đợt Windows Update (độ tin cậy thấp)
    $store = "$win\System32\spp\store\2.0"; if (-not (Test-Path $store)) { $store = "$win\System32\spp\store" }
    $instDate = $null; if ($cv.InstallDate) { $instDate = (Get-Date '1970-01-01').AddSeconds([double]$cv.InstallDate).ToLocalTime() }
    $wuTimes = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient' } -MaxEvents 300 | ForEach-Object { $_.TimeCreated })
    foreach ($rel in 'data.dat','tokens.dat') {
        $it = Get-Item -LiteralPath (Join-Path $store $rel) -Force
        if (-not $it -or -not $instDate) { continue }
        $nearWU = @($wuTimes | Where-Object { [math]::Abs(($_ - $it.LastWriteTime).TotalHours) -lt 48 }).Count -gt 0
        if (-not $nearWU -and $it.LastWriteTime -gt $instDate.AddDays(2) -and $wuTimes.Count) {
            Add-Finding 'Windows' 'Kho SPP bị sửa (độ tin cậy thấp)' D3 "$rel sửa lúc $($it.LastWriteTime.ToString('yyyy-MM-dd HH:mm')), không gần đợt Windows Update" $it.FullName 'TSforge sửa trực tiếp kho SPP; nhưng khắc phục sự cố hợp lệ cũng có thể đổi mốc này.'
        }
    }

    # hosts chặn máy chủ kích hoạt
    $hostsPath = "$win\System32\drivers\etc\hosts"
    $bad = @(Get-Content -LiteralPath $hostsPath -Force | Where-Object { $_ -notmatch '^\s*#' -and $_ -match $ACT_DOMAINS })
    if ($bad.Count) { Add-Finding 'Windows' 'Sửa tệp hosts' D2 "$($bad.Count) dòng chặn máy chủ kích hoạt Microsoft" $hostsPath 'Chặn Microsoft kiểm tra lại bản quyền.' 'Hosts' @{ Lines = $bad } }

    # Defender: ngoại lệ và lịch sử phát hiện
    $mp = Get-MpPreference
    foreach ($x in @($mp.ExclusionPath) + @($mp.ExclusionProcess)) {
        if ("$x" -match "$CRACK_NAMES|\\Windows\\KMS|SECOH-QAD|\\AutoKMS") { Add-Finding 'Windows' 'Ngoại lệ Defender' D1 "Defender bỏ qua: $x" 'Get-MpPreference' 'Công cụ crack thêm ngoại lệ để không bị diệt.' 'DefenderExclusion' @{ Value = "$x" } }
    }
    foreach ($t in @(Get-MpThreatDetection)) {
        $th = Get-MpThreat -ThreatID $t.ThreatID
        if ("$($th.ThreatName) $($t.Resources)" -match 'KMS|Keygen|HackTool|AutoKMS|Ohook') {
            Add-Finding 'Windows' 'Lịch sử Defender' D2 "Defender từng phát hiện $($th.ThreatName) lúc $($t.InitialDetectionTime)" "$($t.Resources)" 'Máy từng có công cụ crack (dấu vết lịch sử).'
        }
    }
    $mpStatus = Get-MpComputerStatus
    $inventory | Add-Member -NotePropertyName Defender -NotePropertyValue $(if ($mpStatus) { "Realtime: $($mpStatus.RealTimeProtectionEnabled), chữ ký: $($mpStatus.AntivirusSignatureLastUpdated)" } else { 'không đọc được' })

    # Lịch sử PowerShell (PSReadLine) của mọi người dùng
    foreach ($h in @(Get-ChildItem 'C:\Users\*\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt' -Force)) {
        $hits = @(Select-String -LiteralPath $h.FullName -Pattern '(?i)(irm|iwr|invoke-restmethod|invoke-webrequest)\b.{0,200}\|\s*(iex|invoke-expression)' |
                  Where-Object { $_.Line -match '(?i)activ|massgrave|get\.activated|kms|hwid|ohook|tsforge' -and $_.Line -notmatch '(?i)license\.info\.vn|LicAudit' })
        if ($hits.Count) { Add-Finding 'Windows' 'Lịch sử lệnh crack' D2 ("Lệnh: " + $hits[0].Line.Trim()) $h.FullName 'Người dùng từng tải và chạy công cụ kích hoạt (dấu vết, không phải cơ chế đang chạy).' 'History' @{ File = $h.FullName; Lines = @($hits | ForEach-Object { $_.Line }) } }
    }

    # HWID / GenuineTicket (chỉ để tham khảo)
    if (Test-Path "$pd\Microsoft\Windows\ClipSVC\GenuineTicket\GenuineTicket.xml") {
        Add-Finding 'Windows' 'HWID (cần xác minh)' D3 'Tồn dư GenuineTicket.xml' "$pd\Microsoft\Windows\ClipSVC\GenuineTicket" 'Có thể là dấu vết HWID/MAS, cũng có thể sinh ra khi nâng cấp hợp lệ.'
    }

    # ---------- Kết luận ----------
    $scanAdmin = $false
    try { $scanAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch {}
    $lv = @($findings | ForEach-Object { $_.Level })
    $verdict = $(if ($lv -contains 'D1') { 'CO_CAN_THIEP' } elseif ($lv -contains 'D2') { 'NGHI_VAN' } elseif ($lv -contains 'D3') { 'CAN_XAC_MINH' } else { 'KHONG_PHAT_HIEN' })
    $winAct = @($winProds | Where-Object { $_.LicenseStatus -eq 1 }).Count -gt 0

    [PSCustomObject]@{
        ScannedAt   = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        IsAdmin     = $scanAdmin
        Verdict     = $verdict
        WindowsActivated = $winAct
        HasBiosOemKey    = [bool]$oemKey
        Inventory   = $inventory
        Licenses    = @($licenses)
        Findings    = $findings.ToArray()   # @(List[object]) trong @{} lỗi "Argument types do not match"
        SoftwareCount = @($software).Count
    }
}

# =============================================================================
#  BÁO CÁO
# =============================================================================
$Script:VerdictText = @{
    CO_CAN_THIEP    = @('Có dấu vết can thiệp', '#c0392b')
    NGHI_VAN        = @('Nghi vấn', '#d35400')
    CAN_XAC_MINH    = @('Cần xác minh', '#b7950b')
    KHONG_PHAT_HIEN = @('Không phát hiện can thiệp', '#1e8449')
    LOI_KET_NOI     = @('Không quét được', '#7f8c8d')
}
$Script:LevelText = @{ D1 = 'Chắc chắn'; D2 = 'Mạnh'; D3 = 'Cần xác minh' }

function ConvertTo-HtmlText([string]$s) { [System.Net.WebUtility]::HtmlEncode("$s") }

function Get-HtmlHead([string]$title) {
@"
<!DOCTYPE html><html lang="vi"><head><meta charset="utf-8"><title>$(ConvertTo-HtmlText $title)</title>
<style>
body{font-family:Roboto,Segoe UI,Arial,sans-serif;margin:32px;color:#222;max-width:1100px}
h1{font-size:22px;margin:0}h2{font-size:17px;margin-top:28px;border-bottom:2px solid #0068ff;padding-bottom:4px}
.brand{color:#0068ff;font-weight:700}.muted{color:#666;font-size:13px}
.badge{display:inline-block;padding:4px 12px;border-radius:12px;color:#fff;font-weight:700}
table{border-collapse:collapse;width:100%;font-size:13px;margin-top:8px}
th,td{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top}th{background:#f3f6fb}
.D1{color:#c0392b;font-weight:700}.D2{color:#d35400;font-weight:700}.D3{color:#b7950b}
.note{background:#fff8e1;border-left:4px solid #f1c40f;padding:10px 14px;font-size:13px;margin-top:24px}
</style></head><body>
<div class="brand">CÔNG TY TNHH NTCOM</div>
"@
}

function Get-HtmlFoot {
@"
<div class="note">Báo cáo do $Script:ToolName v$Script:ToolVersion tạo tự động. Kết quả chỉ cho biết có hay không dấu vết can thiệp kỹ thuật
vào cơ chế kích hoạt, <b>không thay thế việc đối chiếu chứng từ mua bản quyền</b>. Mức "Cần xác minh" có thể là cấu hình hợp lệ
(KMS doanh nghiệp, máy ảo Azure, nâng cấp Windows). Product key đã được che, chỉ hiển thị 5 ký tự cuối.</div>
</body></html>
"@
}

function New-MachineHtml($r) {
    $v = $Script:VerdictText[$r.Verdict]
    $inv = $r.Inventory
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append((Get-HtmlHead "Báo cáo bản quyền - $($inv.ComputerName)"))
    [void]$sb.Append("<h1>Báo cáo rà soát bản quyền phần mềm Microsoft</h1>")
    $cust = $(if ($Customer) { "Khách hàng: <b>$(ConvertTo-HtmlText $Customer)</b> &middot; " } else { '' })
    [void]$sb.Append("<p class='muted'>$cust Máy: <b>$(ConvertTo-HtmlText $inv.ComputerName)</b> &middot; Thời điểm quét: $($r.ScannedAt)</p>")
    [void]$sb.Append("<p>Kết luận: <span class='badge' style='background:$($v[1])'>$($v[0])</span></p>")
    if ($r.Error) { [void]$sb.Append("<p class='D1'>Lỗi: $(ConvertTo-HtmlText $r.Error)</p>"); [void]$sb.Append((Get-HtmlFoot)); return $sb.ToString() }
    if (-not $r.IsAdmin) { [void]$sb.Append("<p class='D2'>Lưu ý: quét không có quyền Administrator, một số mục (Defender, tác vụ, tệp hệ thống) có thể bị bỏ sót.</p>") }

    [void]$sb.Append("<h2>1. Thông tin máy</h2><table>")
    $rows = [ordered]@{
        'Hãng / Model' = "$($inv.Manufacturer) $($inv.Model)"; 'Serial' = $inv.SerialNumber; 'BIOS' = $inv.BiosVersion
        'CPU' = $inv.CPU; 'RAM' = "$($inv.RamGB) GB"; 'Ổ đĩa' = $inv.Disks
        'Hệ điều hành' = "$($inv.OS) $($inv.DisplayVersion) (build $($inv.Build))"; 'Ngày cài' = $inv.InstallDate
        'TPM / Secure Boot' = "$($inv.TPM) / $($inv.SecureBoot)"; 'Key OEM trong BIOS' = "$($inv.BiosOemKey) $($inv.BiosOemEdition)"
        'Defender' = $inv.Defender; 'Miền / Người dùng' = "$($inv.Domain) / $($inv.LoggedOnUser)"
    }
    foreach ($k in $rows.Keys) { [void]$sb.Append("<tr><th style='width:200px'>$k</th><td>$(ConvertTo-HtmlText $rows[$k])</td></tr>") }
    [void]$sb.Append('</table>')

    [void]$sb.Append("<h2>2. Giấy phép Windows và Office</h2><table><tr><th>Loại</th><th>Sản phẩm</th><th>Kênh</th><th>Trạng thái</th><th>Key (5 ký tự cuối)</th><th>Hết hạn</th><th>Máy chủ KMS</th></tr>")
    foreach ($l in $r.Licenses) {
        [void]$sb.Append("<tr><td>$(ConvertTo-HtmlText $l.Kind)</td><td>$(ConvertTo-HtmlText $l.Name)</td><td>$(ConvertTo-HtmlText $l.Channel)</td><td>$(ConvertTo-HtmlText $l.Status)</td><td>$(ConvertTo-HtmlText $l.KeyLast5)</td><td>$($l.ExpiresOn)</td><td>$(ConvertTo-HtmlText $l.KmsHost)</td></tr>")
    }
    [void]$sb.Append('</table>')

    [void]$sb.Append("<h2>3. Dấu hiệu phát hiện ($(@($r.Findings).Count))</h2>")
    if (@($r.Findings).Count -eq 0) { [void]$sb.Append('<p>Không phát hiện dấu vết can thiệp nào trong các mục đã kiểm.</p>') }
    else {
        [void]$sb.Append("<table><tr><th>Mức</th><th>Đối tượng</th><th>Phương thức</th><th>Dấu hiệu</th><th>Vị trí</th><th>Ý nghĩa</th></tr>")
        foreach ($f in ($r.Findings | Sort-Object Level)) {
            [void]$sb.Append("<tr><td class='$($f.Level)'>$($Script:LevelText[$f.Level])</td><td>$($f.Target)</td><td>$(ConvertTo-HtmlText $f.Method)</td><td>$(ConvertTo-HtmlText $f.Signal)</td><td style='word-break:break-all'>$(ConvertTo-HtmlText $f.Location)</td><td>$(ConvertTo-HtmlText $f.Meaning)</td></tr>")
        }
        [void]$sb.Append('</table>')
    }

    [void]$sb.Append("<h2>4. Khuyến nghị</h2><ul>")
    if ($r.Verdict -eq 'CO_CAN_THIEP' -or $r.Verdict -eq 'NGHI_VAN') {
        [void]$sb.Append('<li>Gỡ công cụ crack, dọn cấu hình KMS lạ, tệp hosts và ngoại lệ Defender (NTCOM có thể hỗ trợ).</li>')
        if ($r.HasBiosOemKey) { [void]$sb.Append('<li>Máy có key OEM trong BIOS: có thể kích hoạt lại Windows hợp lệ bằng key này sau khi dọn.</li>') }
        else { [void]$sb.Append('<li>Máy không có key OEM: cần mua giấy phép Windows (Retail/OEM/Volume) phù hợp.</li>') }
        if (@($r.Findings | Where-Object Target -eq 'Office').Count) { [void]$sb.Append('<li>Office: chạy Quick Repair sau khi dọn; trang bị Microsoft 365 hoặc Office LTSC có bản quyền.</li>') }
    } elseif ($r.Verdict -eq 'CAN_XAC_MINH') {
        [void]$sb.Append('<li>Đối chiếu các mục "Cần xác minh" với bộ phận CNTT và chứng từ mua bản quyền.</li>')
    } else { [void]$sb.Append('<li>Không cần xử lý. Lưu giữ chứng từ mua bản quyền để đối chiếu khi kiểm tra.</li>') }
    [void]$sb.Append('</ul>')
    [void]$sb.Append((Get-HtmlFoot))
    $sb.ToString()
}

function New-SummaryHtml($results) {
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append((Get-HtmlHead 'Tổng hợp rà soát bản quyền'))
    [void]$sb.Append("<h1>Tổng hợp rà soát bản quyền phần mềm Microsoft</h1><p class='muted'>$(if($Customer){"Khách hàng: <b>$(ConvertTo-HtmlText $Customer)</b> &middot; "})Số máy: $(@($results).Count) &middot; $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p><table><tr><th>Kết luận</th><th>Số máy</th></tr>")
    foreach ($g in ($results | Group-Object Verdict)) { $v = $Script:VerdictText[$g.Name]; [void]$sb.Append("<tr><td><span class='badge' style='background:$($v[1])'>$($v[0])</span></td><td>$($g.Count)</td></tr>") }
    [void]$sb.Append("</table><h2>Chi tiết từng máy</h2><table><tr><th>Máy</th><th>Model / Serial</th><th>Windows</th><th>Key OEM</th><th>Kết luận</th><th>Số dấu hiệu</th><th>Báo cáo</th></tr>")
    foreach ($r in $results) {
        $v = $Script:VerdictText[$r.Verdict]; $inv = $r.Inventory
        [void]$sb.Append("<tr><td>$(ConvertTo-HtmlText $r.Computer)</td><td>$(ConvertTo-HtmlText "$($inv.Model) / $($inv.SerialNumber)")</td><td>$(ConvertTo-HtmlText $inv.OS)</td><td>$(if($r.HasBiosOemKey){'Có'}else{'Không'})</td><td style='color:$($v[1]);font-weight:700'>$($v[0])</td><td>$(@($r.Findings).Count)</td><td><a href='$($r.HtmlFile)'>Xem</a></td></tr>")
    }
    [void]$sb.Append('</table>'); [void]$sb.Append((Get-HtmlFoot)); $sb.ToString()
}

# =============================================================================
#  XỬ LÝ - chỉ máy cục bộ, cần Administrator. Sao lưu trước, gõ xác nhận.
# =============================================================================
$Script:ActErrors = @{
    '0xC004F069' = 'Key không khớp phiên bản (SKU) đang cài'
    '0xC004F050' = 'Key không hợp lệ'
    '0xC004C003' = 'Key bị Microsoft chặn'
    '0xC004C008' = 'Key đã dùng quá số lần cho phép'
    '0xC004C060' = 'Key không còn hiệu lực'
    '0xC004F074' = 'Không liên lạc được máy chủ KMS'
    '0x8007232B' = 'Không tìm thấy máy chủ KMS (DNS)'
    '0xC004F035' = 'Key Volume không dùng được cho máy này'
    '0x8007007B' = 'Sai loại key hoặc không có máy chủ KMS'
}

function Hide-KeyText([string]$t) { $t -replace '([A-Za-z0-9]{5}-){4}([A-Za-z0-9]{5})', 'XXXXX-XXXXX-XXXXX-XXXXX-$2' }
function Test-KeyFormat([string]$k) { $k -match '^[A-Za-z0-9]{5}(-[A-Za-z0-9]{5}){4}$' }
function Confirm-Word([string]$msg, [string]$word) { (Read-Host "  $msg - gõ $word để đồng ý") -ceq $word }
function Invoke-Slmgr {
    param([string[]]$SlArgs)
    Hide-KeyText ((& cscript.exe //nologo "$env:windir\System32\slmgr.vbs" @SlArgs 2>&1) | Out-String)
}
function Get-ActError([string]$txt) {
    if ($txt -match '0x[0-9A-Fa-f]{8}') { return ('0x' + $Matches[0].Substring(2).ToUpper()) }
    return $null
}
function Show-ActResult([string]$step, [string]$txt) {
    $e = Get-ActError $txt
    if ($e) {
        $why = $(if ($Script:ActErrors.ContainsKey($e)) { $Script:ActErrors[$e] } else { 'xem slui.exe 0x2a ' + $e })
        Write-Host "   [LỖI] $step : $e - $why" -ForegroundColor Red
    } else { Write-Host "   [OK] $step" -ForegroundColor Green }
    return $e
}
function Get-OsppPath {
    foreach ($b in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if (-not $b) { continue }
        foreach ($v in '16','15','14') { $p = "$b\Microsoft Office\Office$v\OSPP.VBS"; if (Test-Path $p) { return $p } }
    }
    return $null
}
function Get-NewBackupDir([string]$tag) {
    $d = Join-Path $OutDir ("backup\$tag-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    $d
}

function Invoke-ActivateWindows {
    param([string]$Key)
    if (-not (Test-KeyFormat $Key)) { Write-Host '   Key phải đủ 25 ký tự dạng XXXXX-XXXXX-XXXXX-XXXXX-XXXXX.' -ForegroundColor Red; return }
    Write-Host ''
    Write-Host '  KÍCH HOẠT WINDOWS BẰNG KEY' -ForegroundColor Cyan
    $e = Show-ActResult 'Cài key (slmgr /ipk)' (Invoke-Slmgr @('/ipk', $Key))
    if ($e -eq '0xC004F069') { Invoke-ChangeEdition -Key $Key; return }
    if ($e) { return }
    [void](Show-ActResult 'Kích hoạt trực tuyến (slmgr /ato)' (Invoke-Slmgr @('/ato')))
    Start-Sleep -Seconds 2
    $ok = @(Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL" | Where-Object { $_.LicenseStatus -eq 1 }).Count
    if ($ok) { Write-Host '   Windows: ĐÃ KÍCH HOẠT' -ForegroundColor Green } else { Write-Host '   Windows: chưa kích hoạt. Kiểm tra mạng hoặc liên hệ nơi bán key.' -ForegroundColor Yellow }
}

function Invoke-ChangeEdition {
    param([string]$Key)
    $cur = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
    Write-Host ''
    Write-Host "  Key không khớp phiên bản đang cài ($cur)." -ForegroundColor Yellow
    Write-Host '  Nâng phiên bản (vd Home lên Pro) đổi được tại chỗ bằng changepk.exe. Hạ phiên bản thường phải cài lại.'
    if (-not (Confirm-Word 'Đổi phiên bản Windows cho khớp key bằng changepk.exe' 'DOIPB')) { Write-Host '  Đã huỷ.'; return }
    try { Start-Process -FilePath 'changepk.exe' -ArgumentList "/ProductKey $Key" -Wait -ErrorAction Stop } catch { Write-Host "   Không chạy được changepk.exe: $_" -ForegroundColor Red }
    $after = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
    if ($after -ne $cur) { Write-Host "   Đã đổi $cur -> $after. Khởi động lại máy rồi kiểm tra kích hoạt." -ForegroundColor Green; return }
    Write-Host '   changepk.exe không đổi được phiên bản (thường gặp khi HẠ xuống Home).' -ForegroundColor Yellow
    if ((Read-Host '  Mở hỗ trợ HẠ VỀ HOME (chỉnh registry, có thể phải Reset Windows)? (y/N)') -match '^[yY]') { Invoke-DowngradeToHome -Key $Key }
}

function Invoke-DowngradeToHome {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Key)
    $cvPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $cv = Get-ItemProperty $cvPath
    $build = [int]$cv.CurrentBuildNumber
    $isWin11 = $build -ge 22000
    $inPlaceOk = $build -ge 26100   # Windows 11 24H2 trở lên: cài lại tại chỗ qua Windows Update, giữ ứng dụng
    Write-Host ''
    Write-Host "  HẠ PHIÊN BẢN VỀ HOME - đang chạy $($cv.ProductName) ($($cv.EditionID), build $build)" -ForegroundColor Cyan
    if ($inPlaceOk) {
        Write-Host '  Bản này cài lại tại chỗ qua Windows Update được, GIỮ ứng dụng và tài liệu.'
        if (-not (Confirm-Word 'Chỉnh registry về Home rồi cài lại qua Windows Update' 'HOME')) { Write-Host '  Đã huỷ.'; return }
    } else {
        Write-Host '  CẢNH BÁO: bản Windows này KHÔNG hạ về Home tại chỗ được. Sau khi chỉnh phải Reset this PC,' -ForegroundColor Red
        Write-Host '  MẤT TOÀN BỘ ỨNG DỤNG đã cài (chỉ giữ được tài liệu nếu chọn Keep my files).' -ForegroundColor Red
        if (-not (Confirm-Word 'Tôi hiểu sẽ phải Reset Windows và mất ứng dụng' 'DONGY')) { Write-Host '  Đã huỷ.'; return }
        if (-not (Confirm-Word 'Chắc chắn tiếp tục' 'TIEPTUC')) { Write-Host '  Đã huỷ.'; return }
    }
    $bk = Get-NewBackupDir 'edition'
    & reg.exe export 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion' (Join-Path $bk 'CurrentVersion.reg') /y | Out-Null
    Write-Host "   Đã sao lưu registry: $bk\CurrentVersion.reg"
    $paths = @($cvPath); if (Test-Path 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion') { $paths += 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion' }
    try {
        foreach ($p in $paths) {
            if ($PSCmdlet.ShouldProcess($p, 'Đặt EditionID = Core')) {
                Set-ItemProperty -LiteralPath $p -Name EditionID -Value 'Core' -ErrorAction Stop
                Set-ItemProperty -LiteralPath $p -Name ProductName -Value 'Windows 10 Home' -ErrorAction Stop
                if ($isWin11) { Set-ItemProperty -LiteralPath $p -Name CompositionEditionID -Value 'Core' -ErrorAction Stop }
            }
        }
        Write-Host '   [OK] Đã chỉnh registry về Home' -ForegroundColor Green
    } catch { Write-Host "   [LỖI] Không sửa được registry: $_" -ForegroundColor Red; return }
    [void](Show-ActResult 'Cài key Home (slmgr /ipk)' (Invoke-Slmgr @('/ipk', $Key)))
    if ($inPlaceOk) {
        Write-Host '  Tiếp theo: Settings > System > Recovery > "Fix problems using Windows Update" > Reinstall now.'
        try { Start-Process 'ms-settings:recovery' } catch {}
        return
    }
    if (-not (Confirm-Word 'Mở Reset this PC ngay (nhớ chọn Keep my files)' 'RESETPC')) {
        Write-Host '  Chưa Reset. Registry đã đổi; khôi phục bằng tệp .reg trong thư mục sao lưu nếu đổi ý.' -ForegroundColor Yellow; return
    }
    try { Start-Process -FilePath 'systemreset.exe' -ErrorAction Stop }
    catch {
        try { Start-Process -FilePath 'SystemSettingsAdminFlows.exe' -ArgumentList 'FeaturedResetPC' -ErrorAction Stop }
        catch { Write-Host '   Không mở được công cụ Reset. Vào Settings > System > Recovery > Reset this PC.' -ForegroundColor Red }
    }
}

function Invoke-ActivateOffice {
    param([string]$Key)
    Write-Host ''
    Write-Host '  KÍCH HOẠT OFFICE' -ForegroundColor Cyan
    if (-not $Key) {
        Write-Host '   [1] Nhập key Office (Retail/MAK)'
        Write-Host '   [2] Microsoft 365: đăng nhập tài khoản trong Word/Excel (File > Account > Sign in)'
        Write-Host '   [0] Quay lại'
        $c = Read-Host '  Chọn'
        if ($c -eq '2') {
            Write-Host '   Mở Word, File > Account > Sign in bằng tài khoản có giấy phép Microsoft 365. Nếu đang dính key Volume, gỡ key đó trước (OSPP.VBS /unpkey:<5 ký tự cuối>).'
            return
        }
        if ($c -ne '1') { return }
        $Key = Read-Host '  Nhập key Office 25 ký tự'
    }
    if (-not (Test-KeyFormat $Key)) { Write-Host '   Key phải đủ 25 ký tự dạng XXXXX-XXXXX-XXXXX-XXXXX-XXXXX.' -ForegroundColor Red; return }
    $ospp = Get-OsppPath
    if ($ospp) {
        $e = Show-ActResult 'Cài key (OSPP.VBS /inpkey)' (Hide-KeyText ((& cscript.exe //nologo $ospp "/inpkey:$Key" 2>&1) | Out-String))
        if ($e) { return }
        [void](Show-ActResult 'Kích hoạt (OSPP.VBS /act)' (Hide-KeyText ((& cscript.exe //nologo $ospp '/act' 2>&1) | Out-String)))
    } else {
        $e = Show-ActResult 'Cài key (slmgr /ipk)' (Invoke-Slmgr @('/ipk', $Key))
        if ($e) { return }
        $last5 = $Key.Substring($Key.Length - 5).ToUpper()
        $p = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='0ff1ce15-a989-479d-af46-f275c6370663' AND PartialProductKey='$last5'" | Select-Object -First 1
        if ($p) { [void](Show-ActResult 'Kích hoạt (slmgr /ato)' (Invoke-Slmgr @('/ato', $p.ID))) }
    }
    Start-Sleep -Seconds 2
    $ok = @(Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='0ff1ce15-a989-479d-af46-f275c6370663' AND PartialProductKey IS NOT NULL" | Where-Object { $_.LicenseStatus -eq 1 }).Count
    if ($ok) { Write-Host '   Office: ĐÃ KÍCH HOẠT' -ForegroundColor Green } else { Write-Host '   Office: chưa kích hoạt.' -ForegroundColor Yellow }
}

function Reset-SppStore {
    [CmdletBinding(SupportsShouldProcess = $true)] param()
    Write-Host ''
    Write-Host '  TÁI TẠO KHO GIẤY PHÉP SPP' -ForegroundColor Cyan
    Write-Host '  Dùng khi có KMS38/TSforge (dữ liệu giả nằm trong kho). Giấy phép hợp lệ có thể phải kích hoạt lại sau đó.'
    if (-not (Confirm-Word 'Tái tạo kho SPP' 'TAITAO')) { Write-Host '  Đã huỷ.'; return }
    $store = "$env:windir\System32\spp\store\2.0"; if (-not (Test-Path $store)) { $store = "$env:windir\System32\spp\store" }
    $bk = Get-NewBackupDir 'spp-store'
    (Invoke-Slmgr @('/dlv')) | Out-File (Join-Path $bk 'slmgr-dlv-truoc.txt') -Encoding UTF8
    $startType = (Get-Service sppsvc).StartType
    if (-not $PSCmdlet.ShouldProcess($store, 'Dừng dịch vụ và đổi tên tệp kho')) { return }
    foreach ($s in 'sppsvc','ClipSVC','osppsvc') { Stop-Service -Name $s -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 2
    $done = 0
    foreach ($rel in 'data.dat','tokens.dat','cache\cache.dat') {
        $p = Join-Path $store $rel
        if (-not (Test-Path -LiteralPath $p)) { continue }
        try {
            Copy-Item -LiteralPath $p -Destination $bk -Force
            Rename-Item -LiteralPath $p -NewName ((Split-Path $rel -Leaf) + '.bak') -Force -ErrorAction Stop
            Write-Host "   [OK] $rel -> .bak" -ForegroundColor Green; $done++
        } catch { Write-Host "   [LỖI] $rel : $_ (khởi động lại máy rồi chạy lại)" -ForegroundColor Red }
    }
    if ($startType) { Set-Service -Name sppsvc -StartupType $startType -ErrorAction SilentlyContinue }
    Start-Service -Name sppsvc -ErrorAction SilentlyContinue
    [void](Invoke-Slmgr @('/rilc'))
    Start-Service -Name ClipSVC -ErrorAction SilentlyContinue
    $new = @('data.dat','tokens.dat' | Where-Object { Test-Path (Join-Path $store $_) }).Count
    Write-Host "   Đã xử lý $done tệp, kho mới: $new/2 tệp. Sao lưu: $bk" -ForegroundColor Cyan
    Write-Host '   KHỞI ĐỘNG LẠI MÁY rồi kích hoạt lại bằng key hợp pháp.' -ForegroundColor Yellow
}

function Invoke-Remediation {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param($result, [string]$backupDir)
    $fixable = @($result.Findings | Where-Object { $_.FixKind })
    New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    Write-Host ''
    Write-Host '  DỌN DẤU VẾT - mỗi nhóm phải gõ NTCOM để xác nhận, Enter để bỏ qua.' -ForegroundColor Yellow
    Write-Host "  Sao lưu tại: $backupDir"
    (Invoke-Slmgr @('/dlv')) | Out-File (Join-Path $backupDir 'slmgr-dlv-truoc.txt') -Encoding UTF8
    if (-not $fixable.Count) { Write-Host '  Không có mục nào dọn tự động được.' -ForegroundColor Green }
    $doneOhook = @{}

    foreach ($grp in ($fixable | Group-Object FixKind)) {
        Write-Host ''
        Write-Host "  Nhóm: $($grp.Name) ($($grp.Count) mục)" -ForegroundColor Cyan
        $grp.Group | ForEach-Object { Write-Host "   - $($_.Signal)" }
        if ((Read-Host '  Gõ NTCOM để dọn nhóm này') -cne 'NTCOM') { Write-Host '  Bỏ qua.'; continue }
        foreach ($f in $grp.Group) {
            try {
                switch ($f.FixKind) {
                    'Hosts' {
                        $h = "$env:windir\System32\drivers\etc\hosts"
                        Copy-Item $h (Join-Path $backupDir 'hosts.bak') -Force
                        if ($PSCmdlet.ShouldProcess($h, 'Xoá dòng chặn kích hoạt')) {
                            $keep = Get-Content $h -Force | Where-Object { $f.FixData.Lines -notcontains $_ }
                            (Get-Item $h -Force).Attributes = 'Normal'
                            Set-Content -LiteralPath $h -Value $keep -Encoding ASCII
                        }
                    }
                    'KmsConfig' {
                        if ($f.FixData.RegKey) { & reg.exe export ($f.FixData.RegKey -replace '^.*::','' -replace '^HKLM:','HKLM') (Join-Path $backupDir ("kms-" + [guid]::NewGuid().ToString('N').Substring(0,6) + '.reg')) /y | Out-Null }
                        if ($PSCmdlet.ShouldProcess($f.Location, 'Xoá cấu hình máy chủ KMS')) {
                            if ($f.FixData.Scope -eq 'Office') { $o = Get-OsppPath; if ($o) { & cscript.exe //nologo $o /remhst | Out-Null } }
                            else { [void](Invoke-Slmgr @('/ckms')) }
                            if ($f.FixData.RegKey) { Remove-ItemProperty -Path $f.FixData.RegKey -Name KeyManagementServiceName, KeyManagementServicePort -ErrorAction SilentlyContinue }
                        }
                    }
                    'Task' {
                        Export-ScheduledTask -TaskName $f.FixData.TaskName -TaskPath $f.FixData.TaskPath | Out-File (Join-Path $backupDir "task-$($f.FixData.TaskName).xml") -Encoding UTF8
                        if ($PSCmdlet.ShouldProcess($f.FixData.TaskName, 'Xoá tác vụ')) { Unregister-ScheduledTask -TaskName $f.FixData.TaskName -TaskPath $f.FixData.TaskPath -Confirm:$false }
                    }
                    'Service' {
                        if ($PSCmdlet.ShouldProcess($f.FixData.Name, 'Dừng và xoá service')) { Stop-Service -Name $f.FixData.Name -Force -ErrorAction SilentlyContinue; & sc.exe delete $f.FixData.Name | Out-Null }
                    }
                    'Process' {
                        if ($PSCmdlet.ShouldProcess("PID $($f.FixData.Pid)", 'Dừng tiến trình')) { Stop-Process -Id $f.FixData.Pid -Force -ErrorAction SilentlyContinue }
                    }
                    'Path' {
                        $p = $f.FixData.Path
                        $dest = Join-Path $backupDir ('quarantine\' + ($p -replace '[:\\]', '_'))
                        if ($PSCmdlet.ShouldProcess($p, 'Chuyển vào cách ly')) {
                            New-Item -ItemType Directory -Path (Split-Path $dest) -Force | Out-Null
                            Move-Item -LiteralPath $p -Destination $dest -Force
                        }
                    }
                    'OhookShared' {
                        $d = $f.FixData.Dir
                        if ($doneOhook.ContainsKey($d)) { break }
                        $doneOhook[$d] = $true
                        $hook = Join-Path $d 'OSPPC.DLL'; $orig = Join-Path $d 'sppcs.dll'
                        $q = Join-Path $backupDir 'quarantine'; New-Item -ItemType Directory -Path $q -Force | Out-Null
                        if ($PSCmdlet.ShouldProcess($d, 'Khôi phục OSPPC.DLL gốc')) {
                            if (Test-Path $hook) { Move-Item -LiteralPath $hook -Destination (Join-Path $q 'OSPPC.DLL.hook') -Force }
                            if (Test-Path $orig) {
                                Rename-Item -LiteralPath $orig -NewName 'OSPPC.DLL' -Force
                                $sig = Get-AuthenticodeSignature (Join-Path $d 'OSPPC.DLL')
                                Write-Host "   OSPPC.DLL gốc đã đặt lại, chữ ký: $($sig.Status)" -ForegroundColor $(if ($sig.Status -eq 'Valid') {'Green'} else {'Yellow'})
                            } else { Write-Host '   Không còn bản OSPPC.DLL gốc: chạy Quick Repair Office để cài lại.' -ForegroundColor Yellow }
                        }
                    }
                    'History' {
                        $file = $f.FixData.File
                        $u = $(if ($file -match '[\\/]Users[\\/]([^\\/]+)') { $Matches[1] } else { 'u' + (Get-Random -Maximum 9999) })
                        Copy-Item -LiteralPath $file -Destination (Join-Path $backupDir "history-$u.txt") -Force
                        if ($PSCmdlet.ShouldProcess($file, "Xoá $(@($f.FixData.Lines).Count) dòng lệnh crack")) {
                            $keep = @(Get-Content -LiteralPath $file -Force | Where-Object { $f.FixData.Lines -notcontains $_ })
                            Set-Content -LiteralPath $file -Value $keep -Encoding UTF8
                        }
                    }
                    'DefenderExclusion' {
                        if ($PSCmdlet.ShouldProcess($f.FixData.Value, 'Gỡ ngoại lệ Defender')) {
                            Remove-MpPreference -ExclusionPath $f.FixData.Value -ErrorAction SilentlyContinue
                            Remove-MpPreference -ExclusionProcess $f.FixData.Value -ErrorAction SilentlyContinue
                        }
                    }
                }
                Write-Host "   [OK] $($f.Signal)" -ForegroundColor Green
            } catch { Write-Host "   [LỖI] $($f.Signal): $_" -ForegroundColor Red }
        }
    }

    # Dữ liệu giả nằm trong kho giấy phép thì phải tái tạo kho
    if (@($result.Findings | Where-Object { $_.Method -match 'TSforge|KMS38|KMS bất thường|KMS vĩnh viễn|Kho SPP' }).Count) {
        Write-Host ''
        Write-Host '  Phát hiện KMS38/TSforge: dữ liệu giả nằm trong kho giấy phép, cần tái tạo kho SPP.' -ForegroundColor Yellow
        Reset-SppStore
    }
    if (@($result.Findings | Where-Object { $_.Method -match 'Vá tệp hệ thống' }).Count) {
        Write-Host '  Có tệp hệ thống bị vá: chạy  sfc /scannow  rồi khởi động lại.' -ForegroundColor Yellow
    }

    # Kích hoạt lại hợp lệ
    Write-Host ''
    Write-Host '  KÍCH HOẠT LẠI HỢP LỆ' -ForegroundColor Cyan
    $oem = (Get-CimInstance SoftwareLicensingService).OA3xOriginalProductKey
    if ($oem) { Write-Host "   Máy có key OEM trong BIOS ($(Hide-KeyText $oem))." }
    Write-Host '   [1] Windows: dùng key OEM trong BIOS' -ForegroundColor $(if ($oem) {'White'} else {'DarkGray'})
    Write-Host '   [2] Windows: nhập key Retail/MAK'
    Write-Host '   [3] Office: nhập key hoặc đăng nhập Microsoft 365'
    Write-Host '   [0] Bỏ qua'
    switch (Read-Host '  Chọn') {
        '1' { if ($oem) { Invoke-ActivateWindows -Key $oem } else { Write-Host '   Máy không có key OEM.' } }
        '2' { Invoke-ActivateWindows -Key (Read-Host '  Nhập key Windows 25 ký tự') }
        '3' { Invoke-ActivateOffice }
    }
    (Invoke-Slmgr @('/dlv')) | Out-File (Join-Path $backupDir 'slmgr-dlv-sau.txt') -Encoding UTF8
}

# =============================================================================
#  QUÉT VÀ XUẤT BÁO CÁO
# =============================================================================
function Invoke-Audit {
    param([string[]]$Targets)
    $Targets = @($Targets | Where-Object { $_ })   # @($null).Count = 1 nên phải lọc, không thì menu rẽ nhầm sang quét từ xa
    $remote = $Targets.Count -gt 0
    $runDir = Join-Path $OutDir (Get-Date -Format 'yyyyMMdd-HHmmss')
    New-Item -ItemType Directory -Path $runDir -Force | Out-Null
    $results = @()
    if ($remote) {
        foreach ($c in $Targets) {
            Write-Host "  Đang quét $c ..." -NoNewline
            try {
                $ic = @{ ComputerName = $c; ScriptBlock = $Script:ScanBlock; ErrorAction = 'Stop' }
                if ($Credential) { $ic.Credential = $Credential }
                $r = Invoke-Command @ic | Select-Object * -ExcludeProperty PSComputerName, RunspaceId, PSShowComputerName
                $r | Add-Member -NotePropertyName Computer -NotePropertyValue $c -Force
                Write-Host " $($Script:VerdictText[$r.Verdict][0])"
            } catch {
                Write-Host ' lỗi kết nối' -ForegroundColor Red
                $r = [PSCustomObject]@{ Computer = $c; Verdict = 'LOI_KET_NOI'; Error = "$_"; Inventory = [PSCustomObject]@{ ComputerName = $c }; Findings = @(); Licenses = @(); HasBiosOemKey = $false; ScannedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') }
            }
            $results += $r
        }
    } else {
        Write-Host '  Đang quét máy này ...'
        $Error.Clear()
        $r = @(& $Script:ScanBlock | Where-Object { $_ -and $_.PSObject.Properties['Verdict'] }) | Select-Object -Last 1
        if (-not $r) {
            Write-Host '  Khối quét không trả kết quả. Xem tệp loi-quet.txt trong thư mục báo cáo và gửi cho NTCOM.' -ForegroundColor Red
            $r = [PSCustomObject]@{ Verdict = 'LOI_KET_NOI'; Error = 'Khối quét không trả kết quả (xem loi-quet.txt)'; Inventory = [PSCustomObject]@{ ComputerName = $env:COMPUTERNAME }; Findings = @(); Licenses = @(); HasBiosOemKey = $false; ScannedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') }
        }
        $r | Add-Member -NotePropertyName Computer -NotePropertyValue $env:COMPUTERNAME -Force
        $results += $r
        # Nhật ký lỗi bị nuốt trong lúc quét (để chẩn đoán máy lạ), chỉ ghi lỗi, không ghi dữ liệu máy
        @($Error | ForEach-Object { "{0} | dòng {1} | {2}" -f $_.FullyQualifiedErrorId, $_.InvocationInfo.ScriptLineNumber, $_.Exception.Message }) |
            Select-Object -Unique | Out-File (Join-Path $runDir 'loi-quet.txt') -Encoding UTF8
    }

    foreach ($r in $results) {
        $base = ($r.Computer -replace '[^\w\.-]', '_')
        $r | Add-Member -NotePropertyName HtmlFile -NotePropertyValue "$base.html" -Force
        $r | ConvertTo-Json -Depth 6 | Out-File (Join-Path $runDir "$base.json") -Encoding UTF8
        if (-not $NoHtml) { New-MachineHtml $r | Out-File (Join-Path $runDir "$base.html") -Encoding UTF8 }
    }
    $results | ForEach-Object {
        [PSCustomObject]@{
            May = $_.Computer; KetLuan = $Script:VerdictText[$_.Verdict][0]; SoDauHieu = @($_.Findings).Count
            Hang = $_.Inventory.Manufacturer; Model = $_.Inventory.Model; Serial = $_.Inventory.SerialNumber
            HeDieuHanh = $_.Inventory.OS; PhienBan = $_.Inventory.EditionID; Build = $_.Inventory.Build; WindowsDaKichHoat = $_.WindowsActivated
            KeyOEM = $_.HasBiosOemKey; DauHieu = (@($_.Findings | ForEach-Object { "[$($_.Level)] $($_.Method)" }) -join '; ')
            Loi = $_.Error
        }
    } | Export-Csv (Join-Path $runDir 'tong-hop.csv') -NoTypeInformation -Encoding UTF8
    if (-not $NoHtml -and $results.Count -gt 1) { New-SummaryHtml $results | Out-File (Join-Path $runDir 'tong-hop.html') -Encoding UTF8 }

    foreach ($r in $results) {
        $v = $Script:VerdictText[$r.Verdict]
        Write-Host ''
        Write-Host "  [$($r.Computer)] $($v[0])" -ForegroundColor $(switch ($r.Verdict) { 'CO_CAN_THIEP' {'Red'} 'NGHI_VAN' {'DarkYellow'} 'CAN_XAC_MINH' {'Yellow'} 'KHONG_PHAT_HIEN' {'Green'} default {'Gray'} })
        foreach ($l in $r.Licenses) { Write-Host ("    {0,-10} {1} | {2} | {3}" -f $l.Kind, $l.Name, $l.Channel, $l.Status) -ForegroundColor DarkGray }
        foreach ($f in ($r.Findings | Sort-Object Level)) { Write-Host "    [$($Script:LevelText[$f.Level])] $($f.Target): $($f.Signal)" }
    }
    Write-Host ''
    Write-Host "  Báo cáo: $runDir" -ForegroundColor Cyan
    if (-not $NoHtml -and -not $remote -and $Host.Name -eq 'ConsoleHost') { try { Start-Process (Join-Path $runDir $results[0].HtmlFile) } catch {} }
    [PSCustomObject]@{ Results = $results; RunDir = $runDir }
}

function Read-Targets([string]$s) {
    if (Test-Path -LiteralPath $s) { return @(Get-Content $s | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^#' }) }
    return @($s -split '[,;\s]+' | Where-Object { $_ })
}

function Show-Menu {
    while ($true) {
        Write-Host ''
        Write-Host '  ================= MENU =================' -ForegroundColor Cyan
        Write-Host '   [1] Quét máy này và xuất báo cáo'
        Write-Host '   [2] Quét, dọn dấu vết crack và kích hoạt lại hợp lệ'
        Write-Host '   [3] Kích hoạt Windows bằng key (OEM trong BIOS / Retail / MAK)'
        Write-Host '   [4] Kích hoạt Office (key hoặc Microsoft 365)'
        Write-Host '   [5] Tái tạo kho giấy phép SPP (sau KMS38/TSforge)'
        Write-Host '   [6] Quét nhiều máy trong mạng (WinRM)'
        Write-Host '   [0] Thoát'
        $c = Read-Host '  Chọn'
        $needAdmin = $c -in '2','3','4','5'
        if ($needAdmin -and -not $isAdmin) { Write-Host '  Mục này cần chạy PowerShell bằng Administrator.' -ForegroundColor Red; continue }
        switch ($c) {
            '1' { [void](Invoke-Audit) }
            '2' { $a = Invoke-Audit; Invoke-Remediation $a.Results[0] (Join-Path $a.RunDir 'backup') }
            '3' {
                $oem = (Get-CimInstance SoftwareLicensingService).OA3xOriginalProductKey
                if ($oem -and (Read-Host "  Dùng key OEM trong BIOS ($(Hide-KeyText $oem))? (Y/n)") -notmatch '^[nN]') { Invoke-ActivateWindows -Key $oem }
                else { Invoke-ActivateWindows -Key (Read-Host '  Nhập key Windows 25 ký tự') }
            }
            '4' { Invoke-ActivateOffice }
            '5' { Reset-SppStore }
            '6' {
                $t = Read-Targets (Read-Host '  Nhập tên/IP các máy (cách nhau dấu phẩy) hoặc đường dẫn tệp danh sách')
                if ($t.Count) {
                    if (-not $Credential -and (Read-Host '  Dùng tài khoản khác để kết nối? (y/N)') -match '^[yY]') { $Credential = Get-Credential }
                    [void](Invoke-Audit -Targets $t)
                }
            }
            '0' { return }
        }
    }
}

# =============================================================================
#  CHẠY
# =============================================================================
# Thư mục báo cáo: mặc định cạnh thư mục đang đứng; nếu đang ở thư mục hệ thống (cửa sổ Admin mở ở System32) thì ra Desktop
if (-not $OutDir) {
    $here = (Get-Location).ProviderPath
    if (-not $here -or $here -like "$env:windir*" -or $here -like "$env:ProgramFiles*") { $here = [Environment]::GetFolderPath('Desktop') }
    $OutDir = Join-Path $here 'NTCOM-LicAudit-Reports'
}

$targets = @()
if ($ComputerName) { $targets += $ComputerName }
if ($ComputerListFile) { $targets += Read-Targets $ComputerListFile }
$remote = $targets.Count -gt 0
$localAction = $Fix -or $ActivateWindowsKey -or $ActivateOfficeKey -or $ResetSppStore
if ($localAction -and $remote) { throw 'Các thao tác dọn/kích hoạt chỉ chạy trên máy cục bộ. Hãy chạy công cụ trực tiếp trên máy đó.' }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host ''
if ($env:NTCOM_LICAUDIT_LOADER -ne '1') { Write-Host "  $Script:ToolName v$Script:ToolVersion - Công ty TNHH NTCOM" -ForegroundColor Cyan }
Write-Host '  Không gửi dữ liệu ra mạng. Mọi thao tác ghi đều sao lưu trước và hỏi xác nhận.' -ForegroundColor DarkGray
if (-not $remote -and -not $isAdmin) { Write-Host '  Cảnh báo: chưa chạy bằng Administrator, kết quả quét có thể thiếu.' -ForegroundColor Yellow }
if ($localAction -and -not $isAdmin) { throw 'Thao tác dọn/kích hoạt cần quyền Administrator.' }

$interactive = $Host.Name -eq 'ConsoleHost' -and [Environment]::UserInteractive
$hasAction = $Scan -or $remote -or $localAction -or $PassThru
if ($Menu -or ($interactive -and -not $hasAction)) { Show-Menu; return }

if ($ActivateWindowsKey) { Invoke-ActivateWindows -Key $ActivateWindowsKey }
if ($ActivateOfficeKey)  { Invoke-ActivateOffice -Key $ActivateOfficeKey }
if ($ResetSppStore)      { Reset-SppStore }
if ($ActivateWindowsKey -or $ActivateOfficeKey -or $ResetSppStore) { if (-not $Fix) { return } }

$audit = Invoke-Audit -Targets $targets
if ($Fix) { Invoke-Remediation $audit.Results[0] (Join-Path $audit.RunDir 'backup') }
if ($PassThru) { $audit.Results }

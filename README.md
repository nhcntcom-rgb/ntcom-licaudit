# NTCOM LicAudit

Công cụ PowerShell của Công ty TNHH NTCOM để rà soát bản quyền Windows/Office, kiểm kê máy và xuất báo cáo giao khách hàng.
Mặc định **chỉ đọc**, không gửi dữ liệu ra mạng, không tải mã từ Internet khi chạy.

## Tính năng

| Nhóm | Nội dung |
|---|---|
| Phát hiện | Office chuyển Retail sang Volume (Mondo, OSPPReady), kho SPP bị sửa (mốc thời gian), KMS lậu (danh sách + hậu tố tên miền), KMS cục bộ (cổng 1688, kiểm chữ ký tiến trình), KMS38, TSforge (KMS4k, ZeroCID), KMS vĩnh viễn bất thường, Ohook Office, hosts chặn máy chủ Microsoft, tác vụ/service/tiến trình/thư mục crack, phần mềm crack đã cài, tệp cấp phép hệ thống mất chữ ký, ngoại lệ và lịch sử Defender, lịch sử lệnh `irm ... \| iex` |
| Kiểm kê | Hãng, model, serial, BIOS, CPU, RAM, ổ đĩa, Windows và build, ngày cài, TPM, Secure Boot, key OEM trong BIOS (che), Office (MSI, C2R, Microsoft 365), Defender |
| Báo cáo | HTML nhận diện NTCOM từng máy, JSON, CSV tổng hợp, HTML tổng hợp nhiều máy |
| Quét nhiều máy | `-ComputerName` hoặc `-ComputerListFile` qua WinRM |
| Dọn dẹp | `-Fix`: dọn hosts, cấu hình KMS lạ, tác vụ, service, tiến trình, tệp crack (cách ly, không xoá), ngoại lệ Defender, dòng lệnh crack trong lịch sử PowerShell, khôi phục OSPPC.DLL gốc (Ohook). Sao lưu trước, gõ `NTCOM` từng nhóm, hỗ trợ `-WhatIf` |
| Tái tạo kho SPP | Tự đề nghị khi có KMS38/TSforge, hoặc `-ResetSppStore`. Gõ `TAITAO` |
| Kích hoạt hợp lệ | Windows bằng key OEM trong BIOS, Retail hoặc MAK (`-ActivateWindowsKey`); Office bằng key hoặc hướng dẫn Microsoft 365 (`-ActivateOfficeKey`). Báo lỗi theo mã (0xC004F069, 0xC004C008...) |
| Đổi phiên bản | Key lệch phiên bản: đổi bằng `changepk.exe` (gõ `DOIPB`); hạ về Home: Windows 11 24H2+ cài lại tại chỗ qua Windows Update (gõ `HOME`), bản cũ hơn phải Reset this PC (gõ `DONGY`, `TIEPTUC`, `RESETPC`) |
| Menu | Chạy không tham số trong cửa sổ PowerShell sẽ mở menu tương tác, hoặc dùng `-Menu` |

Mức kết luận: **Có dấu vết can thiệp** (dấu hiệu chắc chắn) > **Nghi vấn** > **Cần xác minh** (có thể là cấu hình hợp lệ) > **Không phát hiện**.

## Chạy nhanh bằng một dòng lệnh

Mở PowerShell (không cần mở bằng Administrator, công cụ tự hỏi UAC) rồi dán:

```powershell
irm https://raw.githubusercontent.com/nhcntcom-rgb/ntcom-licaudit/main/install.ps1 | iex
```

Truyền tham số khi chạy nhanh:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/nhcntcom-rgb/ntcom-licaudit/main/install.ps1))) -Scan -Customer "Công ty ABC"
```

Bộ nạp `install.ps1` an toàn hơn kiểu `irm | iex` thông thường:
- Tải `NTCOM-LicAudit.ps1` theo **thẻ phiên bản cố định**, không lấy nhánh `main`.
- **So SHA-256** với giá trị ghi sẵn trong bộ nạp; lệch là dừng.
- Lưu ra tệp rồi chạy **chính tệp đã kiểm** khi nâng quyền, không tải lại lần hai.

Máy cơ quan nên tải tệp theo thẻ, tự so `Get-FileHash` với giá trị `$Sha256` trong `install.ps1`, rồi mới chạy (mục dưới).

## Cách chạy từ tệp

PowerShell 5.1 trở lên, mở bằng **Run as Administrator**:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\NTCOM-LicAudit.ps1                                   # mở menu tương tác
.\NTCOM-LicAudit.ps1 -Scan -Customer "Công ty ABC"     # quét ngay không qua menu, ghi tên khách lên báo cáo
.\NTCOM-LicAudit.ps1 -ComputerListFile .\may.txt -Credential (Get-Credential)   # quét nhiều máy
.\NTCOM-LicAudit.ps1 -Fix -WhatIf                      # xem trước việc dọn, không đổi gì
.\NTCOM-LicAudit.ps1 -Fix                              # dọn, tái tạo kho SPP nếu cần, kích hoạt lại
.\NTCOM-LicAudit.ps1 -ActivateWindowsKey XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
.\NTCOM-LicAudit.ps1 -ResetSppStore
```

Báo cáo nằm ở `.\NTCOM-LicAudit-Reports\<thời điểm>\`.

## Kiểm thử

- `tests/Test-Offline.ps1`: cú pháp, phân loại máy chủ KMS, dựng báo cáo HTML từ dữ liệu giả.
- `tests/Test-Rules.ps1`: quy tắc nhận định với WMI giả lập (MAK vĩnh viễn = cần xác minh, GVLK vĩnh viễn = can thiệp, OEM = sạch, máy lắp ráp lấy model/serial bo mạch).
- `tests/Test-ScanBlock.ps1`: chạy THẬT khối quét (trên Linux các lệnh Windows lỗi và bị bỏ qua) và đòi phải ra 1 kết quả.
- `tests/Test-Audit.ps1`: hồi quy lỗi menu [1] ra CSV trống (v1.1.1), khối quét rỗng vẫn ra báo cáo lỗi.
- `tests/Test-Remediation.ps1`: luồng dọn dẹp với lệnh hệ thống giả lập (xoá đúng dòng lịch sử, cách ly tệp, `-WhatIf` không đổi gì, gõ sai chữ xác nhận thì bỏ qua), che key, đọc mã lỗi.

Cả hai chạy được trên Linux bằng `pwsh`.
Phần quét, kích hoạt, đổi phiên bản và tái tạo kho SPP cần kiểm trên máy Windows thật trước khi dùng cho khách.

## Lưu ý

Kết quả chỉ cho biết có hay không dấu vết can thiệp kỹ thuật, không khẳng định bản quyền hợp pháp. Kiểu kích hoạt HWID gần như không phân biệt được với giấy phép số thật.
Kết luận cuối cùng cần người có thẩm quyền đối chiếu chứng từ mua bản quyền.

Ghi công: xem `NOTICE`.

## Lịch sử phiên bản

- 1.1.4 (18/12/2026): Windows/Office kích hoạt MAK báo "cần xác minh nguồn key" (WinLicCheck xếp nhầm MAK vào KMS và kết luận can thiệp); Office Grace khi dùng Microsoft 365 ghi chú là giấy phép tạm; máy lắp ráp lấy model/serial bo mạch.
- 1.1.3 (18/12/2026): sửa khối quét không trả kết quả trên Windows (@(List) trong hashtable lỗi "Argument types do not match"); thêm test chạy thật khối quét.
- 1.1.2 (18/12/2026): sửa lỗi menu [1] không quét (CSV trống); ghi loi-quet.txt để chẩn đoán; không in tiêu đề 2 lần.
- 1.1.1 (18/12/2026): bộ nạp install.ps1 cho lệnh irm | iex, tham số -Scan.
- 1.1.0 (18/12/2026): thêm 2 dấu hiệu Office Retail->Volume và kho SPP; xoá lịch sử crack, khôi phục OSPPC.DLL, tái tạo kho SPP, kích hoạt Windows/Office bằng key, changepk, hạ về Home; menu tương tác.
- 1.0.0 (17/12/2026): bản đầu.

## Phát hành bản mới

1. Sửa mã, tăng `$Script:ToolVersion` trong `NTCOM-LicAudit.ps1`.
2. `python3 tools/set-hash.py v<x.y.z>` để ghi phiên bản và SHA-256 vào `install.ps1`.
3. Commit, tạo thẻ `v<x.y.z>`, push nhánh `main` và thẻ. Thẻ phải có trước khi người dùng chạy lệnh một dòng.

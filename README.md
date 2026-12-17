# NTCOM LicAudit

Công cụ PowerShell của Công ty TNHH NTCOM để rà soát bản quyền Windows/Office, kiểm kê máy và xuất báo cáo giao khách hàng.
Mặc định **chỉ đọc**, không gửi dữ liệu ra mạng, không tải mã từ Internet khi chạy.

## Tính năng

| Nhóm | Nội dung |
|---|---|
| Phát hiện | KMS lậu (danh sách + hậu tố tên miền), KMS cục bộ (cổng 1688, kiểm chữ ký tiến trình), KMS38, TSforge (KMS4k, ZeroCID), KMS vĩnh viễn bất thường, Ohook Office, hosts chặn máy chủ Microsoft, tác vụ/service/tiến trình/thư mục crack, phần mềm crack đã cài, tệp cấp phép hệ thống mất chữ ký, ngoại lệ và lịch sử Defender, lịch sử lệnh `irm ... \| iex` |
| Kiểm kê | Hãng, model, serial, BIOS, CPU, RAM, ổ đĩa, Windows và build, ngày cài, TPM, Secure Boot, key OEM trong BIOS (che), Office (MSI, C2R, Microsoft 365), Defender |
| Báo cáo | HTML nhận diện NTCOM từng máy, JSON, CSV tổng hợp, HTML tổng hợp nhiều máy |
| Quét nhiều máy | `-ComputerName` hoặc `-ComputerListFile` qua WinRM |
| Dọn dẹp (beta) | `-Fix`: dọn hosts, cấu hình KMS lạ, tác vụ, service, tiến trình, tệp crack (cách ly, không xoá), ngoại lệ Defender. Sao lưu trước, gõ `NTCOM` để xác nhận từng nhóm, hỗ trợ `-WhatIf`. Tuỳ chọn kích hoạt lại bằng key OEM trong BIOS |

Mức kết luận: **Có dấu vết can thiệp** (dấu hiệu chắc chắn) > **Nghi vấn** > **Cần xác minh** (có thể là cấu hình hợp lệ) > **Không phát hiện**.

## Cách chạy

PowerShell 5.1 trở lên, mở bằng **Run as Administrator**:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\NTCOM-LicAudit.ps1                                   # quét máy này
.\NTCOM-LicAudit.ps1 -Customer "Công ty ABC"           # ghi tên khách lên báo cáo
.\NTCOM-LicAudit.ps1 -ComputerListFile .\may.txt -Credential (Get-Credential)   # quét nhiều máy
.\NTCOM-LicAudit.ps1 -Fix -WhatIf                      # xem trước việc dọn, không đổi gì
.\NTCOM-LicAudit.ps1 -Fix                              # dọn thật (beta)
```

Báo cáo nằm ở `.\NTCOM-LicAudit-Reports\<thời điểm>\`.

## Kiểm thử

`tests/Test-Offline.ps1` kiểm cú pháp, phân loại máy chủ KMS và dựng báo cáo HTML từ dữ liệu giả. Chạy được trên Linux bằng `pwsh`.
Phần quét và `-Fix` cần kiểm trên máy Windows thật trước khi dùng cho khách.

## Lưu ý

Kết quả chỉ cho biết có hay không dấu vết can thiệp kỹ thuật, không khẳng định bản quyền hợp pháp. Kiểu kích hoạt HWID gần như không phân biệt được với giấy phép số thật.
Kết luận cuối cùng cần người có thẩm quyền đối chiếu chứng từ mua bản quyền.

Ghi công: xem `NOTICE`.

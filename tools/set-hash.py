#!/usr/bin/env python3
"""Phát hành: ghi phiên bản và SHA-256 của NTCOM-LicAudit.ps1 vào install.ps1.
Dùng: python3 tools/set-hash.py v1.1.1   (rồi commit, tạo thẻ đúng tên đó, push cả nhánh lẫn thẻ)"""
import hashlib, re, sys, pathlib
root = pathlib.Path(__file__).resolve().parent.parent
ver = sys.argv[1]
script = (root / 'NTCOM-LicAudit.ps1').read_bytes()
m = re.search(rb"\$Script:ToolVersion = '([\d.]+)'", script)
if not m or 'v' + m.group(1).decode() != ver:
    sys.exit(f"Phiên bản trong NTCOM-LicAudit.ps1 ({m and m.group(1).decode()}) không khớp {ver}")
h = hashlib.sha256(script).hexdigest().upper()
p = root / 'install.ps1'
s = p.read_text(encoding='utf-8-sig')
s = re.sub(r"\$Ver    = '[^']*'", f"$Ver    = '{ver}'", s)
s = re.sub(r"\$Sha256 = '[^']*'", f"$Sha256 = '{h}'", s)
p.write_text(s, encoding='utf-8')  # không BOM: irm | iex đọc như chuỗi
print(ver, h)

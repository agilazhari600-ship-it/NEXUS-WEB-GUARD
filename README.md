# NEXUS WEB GUARD

Dashboard audit konfigurasi keamanan web secara pasif.

## Menjalankan dengan Acode
1. Ekstrak ZIP.
2. Buka folder `nexus-web-guard` di Acode.
3. Buka `index.html` dan jalankan preview.

## Menjalankan dengan Termux
```bash
termux-setup-storage
pkg update -y
pkg install python -y
cd ~/storage/downloads/nexus-web-guard
python -m http.server 8080
```
Buka `http://127.0.0.1:8080`.

## Batasan
- Pemeriksaan otomatis memakai GET biasa dan hanya membaca response yang dibuka oleh kebijakan CORS browser.
- Jika akses lintas-origin diblokir, gunakan audit header manual.
- Hasil adalah indikasi konfigurasi, bukan bukti pasti kerentanan atau jaminan website aman.
- Tidak melakukan eksploitasi, brute force, fuzzing, pemindaian port, atau pengujian autentikasi.
- Gunakan hanya website milik sendiri atau yang telah memberi izin.

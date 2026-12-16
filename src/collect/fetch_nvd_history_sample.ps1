# ดึงตัวอย่าง NVD CVE Change History ช่วงสั้น ๆ เพื่อทดสอบว่าสร้างสถานะย้อนหลังได้หรือไม่
#
# วิธีรัน: เปิด PowerShell ที่โฟลเดอร์โครงการ research-iq-vuln แล้วสั่ง
#   powershell -ExecutionPolicy Bypass -File src\collect\fetch_nvd_history_sample.ps1
# ผล:   data\raw\nvd_history\history_<เริ่ม>_<สิ้นสุด>_<startIndex>.json  (หน้าละไม่เกิน 5,000 รายการ)
#
# ช่วงเริ่มต้นคือ 2023-10-31 ถึง 2023-11-09 (UTC) ซึ่งคร่อม snapshot 2023-11-01 และ 2023-11-08 ที่มีอยู่แล้ว
# เพื่อเทียบกับข้อมูลจาก mirror บน GitHub ได้ เปลี่ยนช่วงได้ด้วย -Start และ -End (ห่างกันไม่เกิน 120 วัน)
# ไม่ใช้ API key จึงเว้น 7 วินาทีระหว่างคำขอ ตามข้อจำกัด 5 คำขอต่อ 30 วินาทีของ NVD

param(
    [string]$Start = "2023-10-31T00:00:00.000Z",
    [string]$End   = "2023-11-09T00:00:00.000Z"
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$outDir = "data\raw\nvd_history"
if (-not (Test-Path "data\raw")) { throw "data\raw not found. Run this from the research-iq-vuln project folder." }
New-Item -ItemType Directory -Force $outDir | Out-Null

$base  = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"
$idx   = 0
$total = -1

while ($true) {
    $file = Join-Path $outDir ("history_{0}_{1}_{2:D7}.json" -f $Start.Substring(0, 10), $End.Substring(0, 10), $idx)
    $url  = $base + "?changeStartDate=" + $Start + "&changeEndDate=" + $End + "&resultsPerPage=5000&startIndex=" + $idx

    $ok = $false
    for ($try = 1; $try -le 5 -and -not $ok; $try++) {
        try {
            Invoke-WebRequest -Uri $url -OutFile $file -TimeoutSec 300 -UseBasicParsing
            $ok = $true
        } catch {
            Write-Host ("  retry {0}: {1}" -f $try, $_.Exception.Message)
            Start-Sleep -Seconds (20 * $try)
        }
    }
    if (-not $ok) { throw "request failed at startIndex $idx" }

    # อ่านเฉพาะส่วนหัวของไฟล์เพื่อหาจำนวนรายการ (ไม่แปลง JSON ทั้งไฟล์ เพราะ PowerShell 5 จำกัดขนาด)
    $fs = [System.IO.File]::OpenRead((Resolve-Path $file))
    $buf = New-Object byte[] 2000
    $read = $fs.Read($buf, 0, 2000)
    $fs.Close()
    $head = [System.Text.Encoding]::UTF8.GetString($buf, 0, $read)

    if ($head -notmatch '"totalResults"\s*:\s*(\d+)') { throw "totalResults not found in response; see $file" }
    $total = [int]$Matches[1]
    if ($head -notmatch '"resultsPerPage"\s*:\s*(\d+)') { throw "resultsPerPage not found in response; see $file" }
    $n = [int]$Matches[1]

    Write-Host ("startIndex {0}: got {1} of {2}" -f $idx, $n, $total)
    $idx += $n
    if ($n -le 0 -or $idx -ge $total) { break }
    Start-Sleep -Seconds 7
}

Write-Host ("done: {0} change records in {1}" -f $idx, $outDir)

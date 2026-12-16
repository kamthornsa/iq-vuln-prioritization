# Download NVD CVE change-history events for a date range (used to rebuild record states for the weeks before the mirror begins)
#
# Run from the repository root in PowerShell:
#   powershell -ExecutionPolicy Bypass -File src\collect\fetch_nvd_history_sample.ps1
# Output: data\raw\nvd_history\history_<start>_<end>_<startIndex>.json  (at most 5,000 events per page)
#
# The default range, 2023-10-31 to 2023-11-09 (UTC), spans the snapshots of 2023-11-01 and 2023-11-08,
# so that rebuilt states can be compared with the mirror. Change the range with -Start and -End (at most 120 days apart).
# No API key is used, so the script waits 7 seconds between requests (NVD limit: 5 requests per 30 seconds).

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

    # read only the head of the file to find the number of results (PowerShell 5 cannot parse the whole JSON file)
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

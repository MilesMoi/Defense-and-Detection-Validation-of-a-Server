# analyze.ps1
param([Parameter(Mandatory=$true)][string]$Name)

$pcapPath   = "C:\lab\captures\$Name.pcapng"
$xmlPath    = "C:\lab\logs\$Name.xml"
$alertsPath = "C:\lab\results\alerts_$Name.csv"
$aiPath     = "C:\lab\results\ai_$Name.json"

Write-Host "Running detector..."
python C:\lab\detector\detector.py --pcap $pcapPath --events $xmlPath --out $alertsPath

Write-Host "Running AI analyst..."
python C:\lab\ai\analyst.py --events $xmlPath --out $aiPath

Write-Host "Detector: $alertsPath"
Write-Host "Analyst:  $aiPath"
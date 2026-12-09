# record.ps1
param(
    [Parameter(Mandatory=$true)][string]$Name,
    [string]$Interface = "Ethernet0",
    [string]$CaptureDir = "C:\lab\captures",
    [string]$LogDir = "C:\lab\logs",
    [string]$EventLog = "ForwardedEvents"
)

$pcapPath = Join-Path $CaptureDir "$Name.pcapng"
$xmlPath  = Join-Path $LogDir "$Name.xml"

$proc = Start-Process -FilePath "C:\Program Files\Wireshark\dumpcap.exe" `
    -ArgumentList "-i `"$Interface`" -w `"$pcapPath`"" -PassThru -NoNewWindow

try {
    Write-Host "Recording to $pcapPath -- go run the attack now."
    Write-Host "Press Ctrl+C here when it's done."
    while ($true) { Start-Sleep -Seconds 1 }
}
finally {
    Write-Host "Stopping capture..."
    Stop-Process -Id $proc.Id -ErrorAction SilentlyContinue

    Write-Host "Exporting $EventLog to $xmlPath..."
    wevtutil qe $EventLog /f:RenderedXml > $xmlPath

    Write-Host "Done: $pcapPath / $xmlPath"
}
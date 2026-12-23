# Kurulu AgKalkan'ı temiz bir Windows'ta uçtan uca dener (yönetici olarak çalıştırılır).
# Npcap/Wireshark kurulu OLMAMALIDIR: amaç, ek program olmadan her şeyin çalıştığını göstermektir.
param([Parameter(Mandatory)][string]$Setup, [string]$Portable, [string]$Shots = "$env:TEMP\agk_shots")
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
function Step($t) { Write-Host "`n=== $t ===" }
function Need($cond, $msg) { if (-not $cond) { throw $msg } }
New-Item -ItemType Directory -Force $Shots | Out-Null

Step 'Ortam'
(Get-CimInstance Win32_OperatingSystem | ForEach-Object { "$($_.Caption) $($_.BuildNumber)" })
Need (-not (Test-Path "$env:SystemRoot\System32\wpcap.dll") -and -not (Test-Path "$env:SystemRoot\System32\Npcap\wpcap.dll")) 'Bu makinede Npcap var, deneme anlamsız'

Step 'Kurulum'
$app = Join-Path $env:ProgramFiles 'AgKalkan'
$p = Start-Process $Setup -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART' -Wait -PassThru
Need ($p.ExitCode -eq 0) "Kurulum hata kodu: $($p.ExitCode)"
$cli = "$app\agkalkan-cli.exe"
Need (Test-Path $cli) 'agkalkan-cli.exe kurulmadı'
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"

# Denemeler boyunca trafik üret
$traffic = Start-Job { while ($true) { curl.exe -s -o NUL https://example.com/; curl.exe -s -o NUL http://example.com/; Resolve-DnsName -DnsOnly github.com -ErrorAction SilentlyContinue | Out-Null; Start-Sleep -Milliseconds 400 } }
try {
    Step 'Arayüzler ve bağlantılar'
    & $cli interfaces; Need ($LASTEXITCODE -eq 0) 'interfaces'
    $conn = & $cli connections; $conn | Select-Object -First 8
    Need ($conn.Count -gt 0) 'connections boş'

    foreach ($engine in 'windows', 'raw') {
        Step "Canlı yakalama: $engine"
        $f = "$env:TEMP\dene_$engine.pcapng"; $out = "$env:TEMP\rapor_$engine"
        & $cli capture -w $f -t 12 --engine $engine; Need ($LASTEXITCODE -eq 0) "capture $engine"
        $r = & $cli $f --out $out; $r
        Need ($LASTEXITCODE -eq 0) "analiz $engine"
        $n = [int](($r | Select-String '^Paket\s*:\s*(\d+)').Matches[0].Groups[1].Value)
        Need ($n -ge 30) "$engine yalnızca $n paket yakaladı"
        Need (Get-ChildItem $out -Recurse -Filter *.csv | Select-String -SimpleMatch 'example.com' -Quiet) "$engine yakalamasında example.com yok"
    }

    Step 'Ağdaki cihazlar'
    $scan = & $cli scan; $scan
    Need ($LASTEXITCODE -eq 0) 'scan'
    Need ($scan.Count -lt 60) 'scan aynı cihazı defalarca listeliyor'
    Need ($scan -match 'bu bilgisayar') 'scan bu bilgisayarı bulamadı'

    Step 'Arayüz: canlı yakalama'
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing, UIAutomationClient, UIAutomationTypes
    Add-Type -Namespace Agk -Name Mouse -MemberDefinition @'
[DllImport("user32.dll")] static extern bool SetCursorPos(int x, int y);
[DllImport("user32.dll")] static extern void mouse_event(uint f, uint x, uint y, uint d, UIntPtr e);
public static void Click(int x, int y) { SetCursorPos(x, y); System.Threading.Thread.Sleep(150); mouse_event(2, 0, 0, 0, UIntPtr.Zero); mouse_event(4, 0, 0, 0, UIntPtr.Zero); }
'@
    function Shot($name) {
        $b = [Windows.Forms.Screen]::PrimaryScreen.Bounds
        $bmp = New-Object Drawing.Bitmap $b.Width, $b.Height
        $g = [Drawing.Graphics]::FromImage($bmp); $g.CopyFromScreen($b.Location, [Drawing.Point]::Empty, $b.Size)
        $bmp.Save("$Shots\$name.jpg", [Drawing.Imaging.ImageFormat]::Jpeg); $g.Dispose(); $bmp.Dispose()
    }
    $dir = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'AgKalkan\Yakalamalar'
    $gui = Start-Process "$app\AgKalkan.exe" -ArgumentList '--live' -PassThru -WindowStyle Maximized
    Start-Sleep 10
    $gui.Refresh(); Need (-not $gui.HasExited) "Arayüz kapandı: $($gui.ExitCode)"
    Write-Host "Pencere: $($gui.MainWindowTitle)"
    Need ($gui.MainWindowTitle -like 'Canlı yakalama*') 'Arayüz canlı yakalamaya geçmedi'
    Need (Get-Process agkalkan-cli -ErrorAction SilentlyContinue) 'Yakalama süreci çalışmıyor'
    Shot 'canli'
    $root = [Windows.Automation.AutomationElement]::FromHandle($gui.MainWindowHandle)
    function Click($name) {
        $all = $root.FindAll('Descendants', [Windows.Automation.Condition]::TrueCondition)
        $e = $all | Where-Object { $_.Current.Name -like "$name*" -and $_.Current.ControlType.ProgrammaticName -match 'Button|Check' } | Select-Object -First 1
        Need $e "Düğme bulunamadı: $name"
        $r = $e.Current.BoundingRectangle
        [Agk.Mouse]::Click([int]($r.X + $r.Width / 2), [int]($r.Y + $r.Height / 2))
    }
    foreach ($pg in @('Uygulamalar', 'uygulamalar'), @('Konuşmalar', 'konusmalar'), @('Paketler', 'paketler')) {
        Click $pg[0]; Start-Sleep 5; Shot $pg[1]
    }
    Click 'Ağdaki cihazlar'; Start-Sleep 1; Click 'Ağı tara'; Start-Sleep 45; Shot 'cihazlar'
    Click 'Yakalamayı durdur'; Start-Sleep 5; Click 'Genel bakış'; Start-Sleep 1; Shot 'genel'
    Need (-not (Get-Process agkalkan-cli -ErrorAction SilentlyContinue)) 'Durdurunca yakalama süreci kapanmadı'
    $cap = Get-ChildItem $dir -Filter *.pcapng | Sort-Object LastWriteTime | Select-Object -Last 1
    Need ($cap -and $cap.Length -gt 10KB) 'Arayüz yakalama dosyası yazmadı'
    & $cli $cap.FullName
    Stop-Process -Id $gui.Id

    Step 'Arayüz çökerse yakalama arkada kalmamalı'
    $gui = Start-Process "$app\AgKalkan.exe" -ArgumentList '--live' -PassThru
    Start-Sleep 7
    Need (Get-Process agkalkan-cli -ErrorAction SilentlyContinue) 'İkinci yakalama başlamadı'
    Stop-Process -Id $gui.Id -Force
    Start-Sleep 6
    Need (-not (Get-Process agkalkan-cli -ErrorAction SilentlyContinue)) 'Yakalama süreci arkada kaldı'
    $st = pktmon status | Out-String; $st
    Need (-not (Test-Path "$env:ProgramData\AgKalkan\pktmon.active")) 'Paket izleyici temizlenmedi'
}
finally { Stop-Job $traffic; Remove-Job $traffic -Force }

if ($Portable) {
    Step 'Taşınabilir sürüm'
    $dir = Join-Path $env:TEMP 'AgKalkan taşınabilir'
    Expand-Archive $Portable $dir -Force
    $gui = Start-Process "$dir\AgKalkan.exe" -PassThru
    Start-Sleep 5
    $gui.Refresh(); Need (-not $gui.HasExited -and $gui.MainWindowTitle -like '*AgKalkan*') 'Taşınabilir sürüm açılmadı'
    Stop-Process -Id $gui.Id
    & "$dir\agkalkan-cli.exe" capture -w "$env:TEMP\zip.pcapng" -t 4; Need ($LASTEXITCODE -eq 0) 'Taşınabilir sürüm yakalayamadı'
}

Step 'Kaldırma'
Start-Process "$app\unins000.exe" -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES' -Wait
Start-Sleep 3
Need (-not (Test-Path "$app\AgKalkan.exe")) 'Kaldırma dosyaları silmedi'
Write-Host "`nTÜM DENEMELER BAŞARILI"
exit 0

<#
.SYNOPSIS
  Cài đặt OGK-Agent trên Windows 10/11 (x64):
  1. Tạo %ProgramData%\OGK và đặt ACL chỉ SYSTEM + Administrators được ghi.
  2. Cài Windows Service `OGKAgentService` chạy LocalSystem + SCM Recovery Options.
  3. Đăng ký `OGKTrayUI` tự khởi chạy ở phiên người dùng chuẩn (NT1 luôn hiển thị).
  4. (Tùy chọn) Trỏ DNS cục bộ dual-stack (127.0.0.1 & ::1) và cấu hình tường lửa
     OGK-DNS-Guard-* chống vượt rào DNS/DoT/DoH (M3).
#>
param(
    [switch]$ConfigureLocalDNS,
    [switch]$DisableDoHBlock,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path "$PSScriptRoot\..").Path
$DataDir = "$env:ProgramData\OGK"
$PythonExe = (Get-Command python).Source
$FirewallPrefix = "OGK-DNS-Guard-"

function Remove-OGKDnsFirewallRules {
    Get-NetFirewallRule -Name "$FirewallPrefix*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    Get-NetFirewallRule -DisplayName "$FirewallPrefix*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

if ($Uninstall) {
    Write-Host "[OGK] Đang dừng và gỡ dịch vụ OGKAgentService..." -ForegroundColor Yellow
    sc.exe stop OGKAgentService 2>$null | Out-Null
    & $PythonExe "$RepoRoot\agent\service\windows_service.py" remove
    Remove-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "OGKTrayUI" -ErrorAction SilentlyContinue
    Write-Host "[OGK] Đang gỡ toàn bộ luật tường lửa $FirewallPrefix*..." -ForegroundColor Yellow
    Remove-OGKDnsFirewallRules
    if ($ConfigureLocalDNS) {
        Write-Host "[OGK] Đang khôi phục DNS IPv4 & IPv6 về DHCP tự động..." -ForegroundColor Yellow
        Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | ForEach-Object {
            Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        }
        ipconfig /flushdns | Out-Null
    }
    Write-Host "[OGK] Gỡ cài đặt hoàn tất." -ForegroundColor Green
    exit 0
}

Write-Host "[OGK] 1/4 Tạo thư mục dữ liệu và đặt Windows ACL tại $DataDir..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
icacls $DataDir /inheritance:r | Out-Null
icacls $DataDir /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)R" | Out-Null

Write-Host "[OGK] 2/4 Cài đặt Windows Service (LocalSystem) + SCM Recovery Options..." -ForegroundColor Cyan
& $PythonExe "$RepoRoot\agent\service\windows_service.py" install
sc.exe config OGKAgentService start= auto | Out-Null
sc.exe failure OGKAgentService reset= 86400 actions= restart/5000/restart/5000/restart/10000 | Out-Null

Write-Host "[OGK] 3/4 Đăng ký OGKTrayUI tự chạy ở phiên người dùng (NT1 minh bạch)..." -ForegroundColor Cyan
$TrayCmd = "`"$PythonExe`" -m agent.tray.tray_app"
Set-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "OGKTrayUI" -Value $TrayCmd

if ($ConfigureLocalDNS) {
    Write-Host "[OGK] 4/4 Trỏ DNS dual-stack (127.0.0.1 & ::1) và áp dụng tường lửa $FirewallPrefix* (M3)..." -ForegroundColor Cyan
    Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.InterfaceAlias -notlike "Loopback*" } | ForEach-Object {
        Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses @("127.0.0.1") -ErrorAction SilentlyContinue
        Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses @("::1") -ErrorAction SilentlyContinue
    }
    ipconfig /flushdns | Out-Null

    # Dọn các luật cũ theo tiền tố trước khi tạo mới
    Remove-OGKDnsFirewallRules

    $NonSystemSddl = "D:(D;;CC;;;SY)(A;;CC;;;WD)"
    $IPv4NonLoopback = @("0.0.0.0-126.255.255.255", "128.0.0.0-255.255.255.255")
    $IPv6NonLoopback = @("::-::0", "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
    $DoHResolversIPv4 = @("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9")
    $DoHResolversIPv6 = @("2606:4700:4700::1111", "2001:4860:4860::8888")

    # Cho phép tiến trình OGK forward DNS upstream (UDP/TCP 53)
    New-NetFirewallRule -Name "${FirewallPrefix}Allow-OGK-UDP53" -DisplayName "${FirewallPrefix}Allow-OGK-UDP53" -Direction Outbound -Action Allow -Protocol UDP -RemotePort 53 -Program $PythonExe -ErrorAction SilentlyContinue | Out-Null
    New-NetFirewallRule -Name "${FirewallPrefix}Allow-OGK-TCP53" -DisplayName "${FirewallPrefix}Allow-OGK-TCP53" -Direction Outbound -Action Allow -Protocol TCP -RemotePort 53 -Program $PythonExe -ErrorAction SilentlyContinue | Out-Null

    # Chặn Outbound UDP/TCP 53 (IPv4 & IPv6, trừ loopback) cho mọi tiến trình ngoài dịch vụ LocalSystem
    New-NetFirewallRule -Name "${FirewallPrefix}DNS-UDP53-v4" -DisplayName "${FirewallPrefix}DNS-UDP53-v4" -Direction Outbound -Action Block -Protocol UDP -RemotePort 53 -RemoteAddress $IPv4NonLoopback -LocalUser $NonSystemSddl -ErrorAction SilentlyContinue | Out-Null
    New-NetFirewallRule -Name "${FirewallPrefix}DNS-TCP53-v4" -DisplayName "${FirewallPrefix}DNS-TCP53-v4" -Direction Outbound -Action Block -Protocol TCP -RemotePort 53 -RemoteAddress $IPv4NonLoopback -LocalUser $NonSystemSddl -ErrorAction SilentlyContinue | Out-Null
    New-NetFirewallRule -Name "${FirewallPrefix}DNS-UDP53-v6" -DisplayName "${FirewallPrefix}DNS-UDP53-v6" -Direction Outbound -Action Block -Protocol UDP -RemotePort 53 -RemoteAddress $IPv6NonLoopback -LocalUser $NonSystemSddl -ErrorAction SilentlyContinue | Out-Null
    New-NetFirewallRule -Name "${FirewallPrefix}DNS-TCP53-v6" -DisplayName "${FirewallPrefix}DNS-TCP53-v6" -Direction Outbound -Action Block -Protocol TCP -RemotePort 53 -RemoteAddress $IPv6NonLoopback -LocalUser $NonSystemSddl -ErrorAction SilentlyContinue | Out-Null

    # Chặn Outbound DoT (TCP/UDP 853) trên cả IPv4 & IPv6
    New-NetFirewallRule -Name "${FirewallPrefix}DoT-TCP853-v4" -DisplayName "${FirewallPrefix}DoT-TCP853-v4" -Direction Outbound -Action Block -Protocol TCP -RemotePort 853 -RemoteAddress $IPv4NonLoopback -ErrorAction SilentlyContinue | Out-Null
    New-NetFirewallRule -Name "${FirewallPrefix}DoT-UDP853-v4" -DisplayName "${FirewallPrefix}DoT-UDP853-v4" -Direction Outbound -Action Block -Protocol UDP -RemotePort 853 -RemoteAddress $IPv4NonLoopback -ErrorAction SilentlyContinue | Out-Null
    New-NetFirewallRule -Name "${FirewallPrefix}DoT-TCP853-v6" -DisplayName "${FirewallPrefix}DoT-TCP853-v6" -Direction Outbound -Action Block -Protocol TCP -RemotePort 853 -RemoteAddress $IPv6NonLoopback -ErrorAction SilentlyContinue | Out-Null
    New-NetFirewallRule -Name "${FirewallPrefix}DoT-UDP853-v6" -DisplayName "${FirewallPrefix}DoT-UDP853-v6" -Direction Outbound -Action Block -Protocol UDP -RemotePort 853 -RemoteAddress $IPv6NonLoopback -ErrorAction SilentlyContinue | Out-Null

    if (-not $DisableDoHBlock) {
        # Chặn Outbound DoH (TCP & UDP 443 chống HTTP/2 & HTTP/3 QUIC) tới các public DoH resolver IPv4/IPv6
        New-NetFirewallRule -Name "${FirewallPrefix}DoH-TCP443-v4" -DisplayName "${FirewallPrefix}DoH-TCP443-v4" -Direction Outbound -Action Block -Protocol TCP -RemotePort 443 -RemoteAddress $DoHResolversIPv4 -ErrorAction SilentlyContinue | Out-Null
        New-NetFirewallRule -Name "${FirewallPrefix}DoH-UDP443-v4" -DisplayName "${FirewallPrefix}DoH-UDP443-v4" -Direction Outbound -Action Block -Protocol UDP -RemotePort 443 -RemoteAddress $DoHResolversIPv4 -ErrorAction SilentlyContinue | Out-Null
        New-NetFirewallRule -Name "${FirewallPrefix}DoH-TCP443-v6" -DisplayName "${FirewallPrefix}DoH-TCP443-v6" -Direction Outbound -Action Block -Protocol TCP -RemotePort 443 -RemoteAddress $DoHResolversIPv6 -ErrorAction SilentlyContinue | Out-Null
        New-NetFirewallRule -Name "${FirewallPrefix}DoH-UDP443-v6" -DisplayName "${FirewallPrefix}DoH-UDP443-v6" -Direction Outbound -Action Block -Protocol UDP -RemotePort 443 -RemoteAddress $DoHResolversIPv6 -ErrorAction SilentlyContinue | Out-Null
    }
} else {
    Write-Host "[OGK] 4/4 Bỏ qua đổi DNS hệ thống (dùng tham số -ConfigureLocalDNS khi bật ở máy trẻ)." -ForegroundColor DarkGray
}

sc.exe start OGKAgentService | Out-Null
Write-Host "[OGK] Cài đặt thành công! OGKAgentService đang chạy." -ForegroundColor Green

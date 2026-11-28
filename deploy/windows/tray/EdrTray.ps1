<#
.SYNOPSIS
    Unified Wazuh + Fibratus + Windows Defender System Tray & Borderless Pop-out Status Panel.
.DESCRIPTION
    Left-clicking the taskbar icon pops out the borderless, OS-themed Status Panel
    anchored above the taskbar (auto-hides on focus loss).
    - Taskbar icon: Green check (3/3), Yellow caution (1-2/3), Red exclamation (0/3), Gray disabled.
    - Service logos: Colored when Running, greyed out when Stopped, greyed out with
      a strikethrough on the icon when Disabled (plain 'Disabled' text).
#>
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$Services = @(
    @{ Name = "WazuhSvc";  Label = "Wazuh Agent";      Sub = "SIEM & Log Collector"; Color = [System.Drawing.Color]::FromArgb(0, 169, 224) },
    @{ Name = "Fibratus";  Label = "Fibratus EDR";     Sub = "ETW Kernel Telemetry"; Color = [System.Drawing.Color]::FromArgb(139, 92, 246) },
    @{ Name = "WinDefend"; Label = "Windows Defender"; Sub = "Antivirus Engine";     Color = [System.Drawing.Color]::FromArgb(16, 185, 129) }
)

function Test-DarkTheme {
    try {
        $val = (Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Name "AppsUseLightTheme" -ErrorAction Stop).AppsUseLightTheme
        return ($val -eq 0)
    } catch {
        return $true
    }
}

$IsDark = Test-DarkTheme
if ($IsDark) {
    $Theme = @{
        Bg = [System.Drawing.Color]::FromArgb(24, 24, 27)
        Fg = [System.Drawing.Color]::FromArgb(244, 244, 245)
        Muted = [System.Drawing.Color]::FromArgb(161, 161, 170)
        Divider = [System.Drawing.Color]::FromArgb(46, 46, 50)
        BtnBg = [System.Drawing.Color]::FromArgb(39, 39, 42)
        BtnBorder = [System.Drawing.Color]::FromArgb(63, 63, 70)
    }
} else {
    $Theme = @{
        Bg = [System.Drawing.Color]::FromArgb(255, 255, 255)
        Fg = [System.Drawing.Color]::FromArgb(24, 24, 27)
        Muted = [System.Drawing.Color]::FromArgb(113, 113, 122)
        Divider = [System.Drawing.Color]::FromArgb(228, 228, 231)
        BtnBg = [System.Drawing.Color]::FromArgb(244, 244, 245)
        BtnBorder = [System.Drawing.Color]::FromArgb(212, 212, 216)
    }
}

function New-StatusIcon {
    param([string]$Kind)
    $bmp = New-Object System.Drawing.Bitmap 32, 32
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    switch ($Kind) {
        "ok" {
            $brush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(34, 197, 94))
            $g.FillEllipse($brush, 2, 2, 28, 28)
            $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), 3.2
            $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
            $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
            $g.DrawLines($pen, @(
                (New-Object System.Drawing.Point 9, 17),
                (New-Object System.Drawing.Point 14, 22),
                (New-Object System.Drawing.Point 23, 11)
            ))
        }
        "warn" {
            $brush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(234, 179, 8))
            $pts = @(
                (New-Object System.Drawing.Point 16, 3),
                (New-Object System.Drawing.Point 2, 28),
                (New-Object System.Drawing.Point 30, 28)
            )
            $g.FillPolygon($brush, $pts)
            $fg = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(31, 41, 55))
            $g.FillRectangle($fg, 14, 12, 4, 9)
            $g.FillEllipse($fg, 14, 23, 4, 4)
        }
        "error" {
            $brush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(239, 68, 68))
            $g.FillEllipse($brush, 2, 2, 28, 28)
            $fg = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::White)
            $g.FillRectangle($fg, 14, 8, 4, 10)
            $g.FillEllipse($fg, 14, 21, 4, 4)
        }
        default {
            $brush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(107, 114, 128))
            $g.FillEllipse($brush, 2, 2, 28, 28)
            $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), 3.0
            $g.DrawLine($pen, 9, 23, 23, 9)
        }
    }
    $g.Dispose()
    return [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
}

function New-ServiceLogoBitmap {
    param([string]$SvcName, [System.Drawing.Color]$BrandColor, [string]$HumanState)
    $bmp = New-Object System.Drawing.Bitmap 32, 32
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $isRunning = ($HumanState -eq "Running")
    $isDisabled = ($HumanState -eq "Disabled")
    $fillColor = if ($isRunning) { $BrandColor } else { [System.Drawing.Color]::FromArgb(145, 107, 114, 128) }
    $brush = New-Object System.Drawing.SolidBrush $fillColor
    $g.FillEllipse($brush, 2, 2, 28, 28)

    $letter = switch ($SvcName) { "WazuhSvc" { "W" } "Fibratus" { "F" } default { "D" } }
    $font = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Bold)
    $sf = New-Object System.Drawing.StringFormat
    $sf.Alignment = [System.Drawing.StringAlignment]::Center
    $sf.LineAlignment = [System.Drawing.StringAlignment]::Center
    $g.DrawString($letter, $font, [System.Drawing.Brushes]::White, (New-Object System.Drawing.RectangleF 2, 2, 28, 28), $sf)

    if ($isDisabled) {
        $strikePen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(239, 68, 68)), 3.0
        $strikePen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
        $strikePen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
        $g.DrawLine($strikePen, 4, 28, 28, 4)
    }
    $g.Dispose()
    return $bmp
}

$Icons = @{
    ok       = New-StatusIcon "ok"
    warn     = New-StatusIcon "warn"
    error    = New-StatusIcon "error"
    disabled = New-StatusIcon "disabled"
}

$NotifyIcon = New-Object System.Windows.Forms.NotifyIcon
$NotifyIcon.Visible = $true
$NotifyIcon.Text = "Wazuh + Fibratus + Defender"

function Invoke-ServiceControl {
    param([string]$Action, [string[]]$Names)
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $cmds = ($Names | ForEach-Object {
        switch ($Action) {
            "start"   { "Start-Service -Name '$_' -ErrorAction SilentlyContinue" }
            "stop"    { "Stop-Service -Name '$_' -Force -ErrorAction SilentlyContinue" }
            "restart" { "Restart-Service -Name '$_' -Force -ErrorAction SilentlyContinue" }
        }
    }) -join "; "

    try {
        if ($isAdmin) { Invoke-Expression $cmds }
        else { Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -Wait -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"$cmds`"" }
    } catch {
        $NotifyIcon.ShowBalloonTip(3000, "Wazuh + Fibratus EDR", "Action '$Action' failed or was cancelled.", [System.Windows.Forms.ToolTipIcon]::Warning)
    }
    Update-TrayStatus
}

# Borderless Pop-Out Status Panel
$Form = New-Object System.Windows.Forms.Form
$Form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::None
$Form.ShowInTaskbar = $false
$Form.TopMost = $true
$Form.Size = New-Object System.Drawing.Size(432, 266)
$Form.BackColor = $Theme.Bg
$Form.ForeColor = $Theme.Fg
$Form.Add_Deactivate({ $Form.Hide() })
$Form.Add_Paint({
    param($s, $e)
    $pen = New-Object System.Drawing.Pen $Theme.BtnBorder, 1
    $e.Graphics.DrawRectangle($pen, 0, 0, $Form.Width - 1, $Form.Height - 1)
})

function Show-PopOutPanel {
    if ($Form.Visible) { $Form.Hide(); return }
    $wa = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $Form.Location = New-Object System.Drawing.Point(($wa.Right - $Form.Width - 12), ($wa.Bottom - $Form.Height - 12))
    $Form.Show()
    $Form.Activate()
}

function Add-Divider {
    param([int]$YPos)
    $div = New-Object System.Windows.Forms.Panel
    $div.Location = New-Object System.Drawing.Point(1, $YPos)
    $div.Size = New-Object System.Drawing.Size(($Form.Width - 2), 1)
    $div.BackColor = $Theme.Divider
    $Form.Controls.Add($div)
}

function New-FlatBtn {
    param([string]$Text, [int]$X, [int]$Y, [int]$W)
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $Text
    $b.Location = New-Object System.Drawing.Point($X, $Y)
    $b.Size = New-Object System.Drawing.Size($W, 26)
    $b.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $b.FlatAppearance.BorderColor = $Theme.BtnBorder
    $b.FlatAppearance.BorderSize = 1
    $b.BackColor = $Theme.BtnBg
    $b.ForeColor = $Theme.Fg
    $b.Font = New-Object System.Drawing.Font("Segoe UI", 8.5)
    return $b
}

$HeaderTitle = New-Object System.Windows.Forms.Label
$HeaderTitle.Location = New-Object System.Drawing.Point(14, 12)
$HeaderTitle.Size = New-Object System.Drawing.Size(230, 18)
$HeaderTitle.Font = New-Object System.Drawing.Font("Segoe UI", 9.5, [System.Drawing.FontStyle]::Bold)
$Form.Controls.Add($HeaderTitle)

$HeaderSub = New-Object System.Windows.Forms.Label
$HeaderSub.Location = New-Object System.Drawing.Point(14, 31)
$HeaderSub.Size = New-Object System.Drawing.Size(230, 16)
$HeaderSub.ForeColor = $Theme.Muted
$HeaderSub.Font = New-Object System.Drawing.Font("Segoe UI", 8)
$Form.Controls.Add($HeaderSub)

$BtnStartAll = New-FlatBtn "Start All" 262 15 74
$BtnStopAll = New-FlatBtn "Stop All" 342 15 74
$BtnStartAll.Add_Click({ Invoke-ServiceControl -Action "start" -Names ($Services | ForEach-Object { $_.Name }) })
$BtnStopAll.Add_Click({ Invoke-ServiceControl -Action "stop" -Names ($Services | ForEach-Object { $_.Name }) })
$Form.Controls.Add($BtnStartAll)
$Form.Controls.Add($BtnStopAll)

$PanelRows = @{}
$y = 56
foreach ($svc in $Services) {
    Add-Divider $y
    $pic = New-Object System.Windows.Forms.PictureBox
    $pic.Location = New-Object System.Drawing.Point(14, ($y + 12))
    $pic.Size = New-Object System.Drawing.Size(32, 32)
    $Form.Controls.Add($pic)

    $lblName = New-Object System.Windows.Forms.Label
    $lblName.Text = $svc.Label
    $lblName.Location = New-Object System.Drawing.Point(56, ($y + 10))
    $lblName.Size = New-Object System.Drawing.Size(112, 18)
    $lblName.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
    $Form.Controls.Add($lblName)

    $lblState = New-Object System.Windows.Forms.Label
    $lblState.Location = New-Object System.Drawing.Point(170, ($y + 11))
    $lblState.Size = New-Object System.Drawing.Size(68, 16)
    $lblState.Font = New-Object System.Drawing.Font("Segoe UI", 8.5, [System.Drawing.FontStyle]::Bold)
    $Form.Controls.Add($lblState)

    $lblSub = New-Object System.Windows.Forms.Label
    $lblSub.Text = $svc.Sub
    $lblSub.Location = New-Object System.Drawing.Point(56, ($y + 29))
    $lblSub.Size = New-Object System.Drawing.Size(176, 16)
    $lblSub.ForeColor = $Theme.Muted
    $lblSub.Font = New-Object System.Drawing.Font("Segoe UI", 8)
    $Form.Controls.Add($lblSub)

    $svcName = $svc.Name
    $bStart = New-FlatBtn "Start" 244 ($y + 15) 50
    $bStop = New-FlatBtn "Stop" 298 ($y + 15) 50
    $bRestart = New-FlatBtn "Restart" 352 ($y + 15) 64
    $bStart.Add_Click({ Invoke-ServiceControl -Action "start" -Names @($using:svcName) }.GetNewClosure())
    $bStop.Add_Click({ Invoke-ServiceControl -Action "stop" -Names @($using:svcName) }.GetNewClosure())
    $bRestart.Add_Click({ Invoke-ServiceControl -Action "restart" -Names @($using:svcName) }.GetNewClosure())
    $Form.Controls.Add($bStart)
    $Form.Controls.Add($bStop)
    $Form.Controls.Add($bRestart)

    $PanelRows[$svc.Name] = @{ Pic = $pic; State = $lblState; Start = $bStart; Stop = $bStop; Color = $svc.Color }
    $y += 56
}

Add-Divider $y
$FootLbl = New-Object System.Windows.Forms.Label
$FootLbl.Text = "Auto-refreshes every 5s"
$FootLbl.Location = New-Object System.Drawing.Point(14, ($y + 14))
$FootLbl.Size = New-Object System.Drawing.Size(180, 16)
$FootLbl.ForeColor = $Theme.Muted
$FootLbl.Font = New-Object System.Drawing.Font("Segoe UI", 8)
$Form.Controls.Add($FootLbl)

$BtnQuit = New-FlatBtn "Quit Tray" 342 ($y + 9) 74
$BtnQuit.Add_Click({ $NotifyIcon.Visible = $false; [System.Windows.Forms.Application]::Exit() })
$Form.Controls.Add($BtnQuit)

# Minimal Right-Click Menu (Left-Click pops out Status Panel directly)
$Menu = New-Object System.Windows.Forms.ContextMenuStrip
$OpenItem = New-Object System.Windows.Forms.ToolStripMenuItem "Open Status Panel"
$OpenItem.Add_Click({ Show-PopOutPanel })
$AgentStatusItem = New-Object System.Windows.Forms.ToolStripMenuItem "Agent Status: Checking..."
$AgentStatusItem.Enabled = $false
$QuitMenuItem = New-Object System.Windows.Forms.ToolStripMenuItem "Quit Tray"
$QuitMenuItem.Add_Click({ $NotifyIcon.Visible = $false; [System.Windows.Forms.Application]::Exit() })
$Menu.Items.Add($OpenItem) | Out-Null
$Menu.Items.Add($AgentStatusItem) | Out-Null
$Menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null
$Menu.Items.Add($QuitMenuItem) | Out-Null
$NotifyIcon.ContextMenuStrip = $Menu
$NotifyIcon.Add_MouseClick({
    param($s, $e)
    if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Left) { Show-PopOutPanel }
})

function Update-TrayStatus {
    $running = 0
    $disabledCount = 0

    foreach ($svc in $Services) {
        $s = Get-Service -Name $svc.Name -ErrorAction SilentlyContinue
        $row = $PanelRows[$svc.Name]

        if ($null -eq $s) {
            $human = "Disabled"
            $disabledCount++
            $isRunning = $false
        } else {
            $isRunning = ($s.Status -eq "Running")
            $isDis = ($s.StartType.ToString() -eq "Disabled")
            if ($isRunning) { $running++; $human = "Running" }
            elseif ($isDis) { $disabledCount++; $human = "Disabled" }
            else { $human = "Stopped" }
        }

        $row.Pic.Image = New-ServiceLogoBitmap -SvcName $svc.Name -BrandColor $row.Color -HumanState $human
        $row.State.Text = $human
        $row.State.ForeColor = switch ($human) {
            "Running" { [System.Drawing.Color]::FromArgb(22, 163, 74) }
            "Stopped" { [System.Drawing.Color]::FromArgb(202, 138, 4) }
            default   { $Theme.Muted }
        }
        $row.Start.Enabled = -not $isRunning
        $row.Stop.Enabled = $isRunning
    }

    if ($disabledCount -eq $Services.Count) {
        $AgentStatusItem.Text = "Agent Status: Disabled"
        $HeaderTitle.Text = "Agent Status: Disabled"
        $HeaderSub.Text = "All services disabled"
        $NotifyIcon.Icon = $Icons["disabled"]
    } elseif ($running -eq $Services.Count) {
        $AgentStatusItem.Text = "Agent Status: Enabled (3/3 Running)"
        $HeaderTitle.Text = "Agent Status: Enabled"
        $HeaderSub.Text = "3 of 3 services running"
        $NotifyIcon.Icon = $Icons["ok"]
    } elseif ($running -ge 1) {
        $AgentStatusItem.Text = "Agent Status: Enabled ($running/3 Running)"
        $HeaderTitle.Text = "Agent Status: Enabled"
        $HeaderSub.Text = "$running of 3 services running"
        $NotifyIcon.Icon = $Icons["warn"]
    } else {
        $AgentStatusItem.Text = "Agent Status: Enabled (0/3 Running)"
        $HeaderTitle.Text = "Agent Status: Enabled"
        $HeaderSub.Text = "0 of 3 services running"
        $NotifyIcon.Icon = $Icons["error"]
    }
}

$Timer = New-Object System.Windows.Forms.Timer
$Timer.Interval = 5000
$Timer.Add_Tick({ Update-TrayStatus })
$Timer.Start()

Update-TrayStatus
[System.Windows.Forms.Application]::Run()

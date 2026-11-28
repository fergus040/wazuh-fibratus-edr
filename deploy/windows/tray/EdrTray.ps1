<#
.SYNOPSIS
    Unified Wazuh + Fibratus + Windows Defender System Tray & Pop-out Status Panel.
.DESCRIPTION
    Monitors and controls WazuhSvc, Fibratus, and WinDefend services using built-in
    .NET System.Windows.Forms.
    - Taskbar icon: Green check (3/3), Yellow caution (1-2/3), Red exclamation (0/3), Gray disabled.
    - Status Panel (double-click tray or click 'Open Status Panel...'):
      Colored service logos when Running, greyed out when Stopped, greyed out with
      a strikethrough on the icon when Disabled (plain 'Disabled' text).
#>
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$Services = @(
    @{ Name = "WazuhSvc";  Label = "Wazuh Agent";      Sub = "SIEM & Log Collector";   Color = [System.Drawing.Color]::FromArgb(0, 169, 224) },
    @{ Name = "Fibratus";  Label = "Fibratus EDR";     Sub = "ETW Kernel Telemetry";   Color = [System.Drawing.Color]::FromArgb(139, 92, 246) },
    @{ Name = "WinDefend"; Label = "Windows Defender"; Sub = "Antivirus Engine";       Color = [System.Drawing.Color]::FromArgb(16, 185, 129) }
)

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

    switch ($SvcName) {
        "WazuhSvc" {
            $g.FillEllipse($brush, 2, 2, 28, 28)
            $font = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Bold)
            $sf = New-Object System.Drawing.StringFormat
            $sf.Alignment = [System.Drawing.StringAlignment]::Center
            $sf.LineAlignment = [System.Drawing.StringAlignment]::Center
            $g.DrawString("W", $font, [System.Drawing.Brushes]::White, (New-Object System.Drawing.RectangleF 2, 2, 28, 28), $sf)
        }
        "Fibratus" {
            $g.FillEllipse($brush, 2, 2, 28, 28)
            $font = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Bold)
            $sf = New-Object System.Drawing.StringFormat
            $sf.Alignment = [System.Drawing.StringAlignment]::Center
            $sf.LineAlignment = [System.Drawing.StringAlignment]::Center
            $g.DrawString("F", $font, [System.Drawing.Brushes]::White, (New-Object System.Drawing.RectangleF 2, 2, 28, 28), $sf)
        }
        default {
            $g.FillEllipse($brush, 2, 2, 28, 28)
            $font = New-Object System.Drawing.Font("Segoe UI", 12, [System.Drawing.FontStyle]::Bold)
            $sf = New-Object System.Drawing.StringFormat
            $sf.Alignment = [System.Drawing.StringAlignment]::Center
            $sf.LineAlignment = [System.Drawing.StringAlignment]::Center
            $g.DrawString("D", $font, [System.Drawing.Brushes]::White, (New-Object System.Drawing.RectangleF 2, 2, 28, 28), $sf)
        }
    }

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
        if ($isAdmin) {
            Invoke-Expression $cmds
        } else {
            Start-Process powershell.exe -Verb RunAs -WindowStyle Hidden -Wait -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"$cmds`""
        }
    } catch {
        $NotifyIcon.ShowBalloonTip(3000, "Wazuh + Fibratus EDR", "Action '$Action' failed or was cancelled.", [System.Windows.Forms.ToolTipIcon]::Warning)
    }
    Update-TrayStatus
}

# Modern Pop-out Status Panel Form
$Form = New-Object System.Windows.Forms.Form
$Form.Text = "Wazuh + Fibratus EDR"
$Form.Size = New-Object System.Drawing.Size(450, 290)
$Form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
$Form.MaximizeBox = $false
$Form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
$Form.BackColor = [System.Drawing.Color]::FromArgb(24, 24, 27)
$Form.ForeColor = [System.Drawing.Color]::FromArgb(244, 244, 245)
$Form.Add_FormClosing({
    param($s, $e)
    if ($e.CloseReason -eq [System.Windows.Forms.CloseReason]::UserClosing) {
        $e.Cancel = $true
        $Form.Hide()
    }
})

$HeaderTitle = New-Object System.Windows.Forms.Label
$HeaderTitle.Location = New-Object System.Drawing.Point(16, 14)
$HeaderTitle.Size = New-Object System.Drawing.Size(230, 20)
$HeaderTitle.Font = New-Object System.Drawing.Font("Segoe UI", 10.5, [System.Drawing.FontStyle]::Bold)
$Form.Controls.Add($HeaderTitle)

$HeaderSub = New-Object System.Windows.Forms.Label
$HeaderSub.Location = New-Object System.Drawing.Point(16, 35)
$HeaderSub.Size = New-Object System.Drawing.Size(230, 18)
$HeaderSub.ForeColor = [System.Drawing.Color]::FromArgb(161, 161, 170)
$HeaderSub.Font = New-Object System.Drawing.Font("Segoe UI", 8.5)
$Form.Controls.Add($HeaderSub)

$BtnStartAll = New-Object System.Windows.Forms.Button
$BtnStartAll.Text = "Start All"
$BtnStartAll.Location = New-Object System.Drawing.Point(268, 18)
$BtnStartAll.Size = New-Object System.Drawing.Size(74, 26)
$BtnStartAll.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
$BtnStartAll.BackColor = [System.Drawing.Color]::FromArgb(63, 63, 70)
$BtnStartAll.Add_Click({ Invoke-ServiceControl -Action "start" -Names ($Services | ForEach-Object { $_.Name }) })
$Form.Controls.Add($BtnStartAll)

$BtnStopAll = New-Object System.Windows.Forms.Button
$BtnStopAll.Text = "Stop All"
$BtnStopAll.Location = New-Object System.Drawing.Point(348, 18)
$BtnStopAll.Size = New-Object System.Drawing.Size(74, 26)
$BtnStopAll.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
$BtnStopAll.BackColor = [System.Drawing.Color]::FromArgb(63, 63, 70)
$BtnStopAll.Add_Click({ Invoke-ServiceControl -Action "stop" -Names ($Services | ForEach-Object { $_.Name }) })
$Form.Controls.Add($BtnStopAll)

$PanelRows = @{}
$y = 66
foreach ($svc in $Services) {
    $card = New-Object System.Windows.Forms.Panel
    $card.Location = New-Object System.Drawing.Point(16, $y)
    $card.Size = New-Object System.Drawing.Size(406, 56)
    $card.BackColor = [System.Drawing.Color]::FromArgb(39, 39, 42)

    $pic = New-Object System.Windows.Forms.PictureBox
    $pic.Location = New-Object System.Drawing.Point(12, 12)
    $pic.Size = New-Object System.Drawing.Size(32, 32)
    $card.Controls.Add($pic)

    $lblName = New-Object System.Windows.Forms.Label
    $lblName.Text = $svc.Label
    $lblName.Location = New-Object System.Drawing.Point(54, 10)
    $lblName.Size = New-Object System.Drawing.Size(115, 18)
    $lblName.Font = New-Object System.Drawing.Font("Segoe UI", 9, [System.Drawing.FontStyle]::Bold)
    $card.Controls.Add($lblName)

    $lblState = New-Object System.Windows.Forms.Label
    $lblState.Location = New-Object System.Drawing.Point(170, 10)
    $lblState.Size = New-Object System.Drawing.Size(70, 18)
    $lblState.Font = New-Object System.Drawing.Font("Segoe UI", 8.5, [System.Drawing.FontStyle]::Bold)
    $card.Controls.Add($lblState)

    $lblSub = New-Object System.Windows.Forms.Label
    $lblSub.Text = $svc.Sub
    $lblSub.Location = New-Object System.Drawing.Point(54, 30)
    $lblSub.Size = New-Object System.Drawing.Size(180, 16)
    $lblSub.ForeColor = [System.Drawing.Color]::FromArgb(161, 161, 170)
    $lblSub.Font = New-Object System.Drawing.Font("Segoe UI", 8)
    $card.Controls.Add($lblSub)

    $svcName = $svc.Name
    $bStart = New-Object System.Windows.Forms.Button
    $bStart.Text = "Start"
    $bStart.Location = New-Object System.Drawing.Point(242, 15)
    $bStart.Size = New-Object System.Drawing.Size(48, 26)
    $bStart.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $bStart.BackColor = [System.Drawing.Color]::FromArgb(63, 63, 70)
    $bStart.Add_Click({ Invoke-ServiceControl -Action "start" -Names @($using:svcName) }.GetNewClosure())
    $card.Controls.Add($bStart)

    $bStop = New-Object System.Windows.Forms.Button
    $bStop.Text = "Stop"
    $bStop.Location = New-Object System.Drawing.Point(294, 15)
    $bStop.Size = New-Object System.Drawing.Size(48, 26)
    $bStop.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $bStop.BackColor = [System.Drawing.Color]::FromArgb(63, 63, 70)
    $bStop.Add_Click({ Invoke-ServiceControl -Action "stop" -Names @($using:svcName) }.GetNewClosure())
    $card.Controls.Add($bStop)

    $bRestart = New-Object System.Windows.Forms.Button
    $bRestart.Text = "Restart"
    $bRestart.Location = New-Object System.Drawing.Point(346, 15)
    $bRestart.Size = New-Object System.Drawing.Size(52, 26)
    $bRestart.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
    $bRestart.BackColor = [System.Drawing.Color]::FromArgb(63, 63, 70)
    $bRestart.Add_Click({ Invoke-ServiceControl -Action "restart" -Names @($using:svcName) }.GetNewClosure())
    $card.Controls.Add($bRestart)

    $Form.Controls.Add($card)
    $PanelRows[$svc.Name] = @{ Pic = $pic; State = $lblState; Start = $bStart; Stop = $bStop; Color = $svc.Color }
    $y += 64
}

# Context Menu
$Menu = New-Object System.Windows.Forms.ContextMenuStrip
$AgentStatusItem = New-Object System.Windows.Forms.ToolStripMenuItem "Agent Status: Checking..."
$AgentStatusItem.Enabled = $false
$OpenPanelItem = New-Object System.Windows.Forms.ToolStripMenuItem "Open Status Panel..."
$OpenPanelItem.Add_Click({ $Form.Show(); $Form.Activate() })
$Menu.Items.Add($AgentStatusItem) | Out-Null
$Menu.Items.Add($OpenPanelItem) | Out-Null
$Menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

$ServiceMenuItems = @{}
$ServiceControls = @{}
foreach ($svc in $Services) {
    $mi = New-Object System.Windows.Forms.ToolStripMenuItem "$($svc.Label) — Checking"
    $startSub = New-Object System.Windows.Forms.ToolStripMenuItem "Start $($svc.Label)"
    $stopSub = New-Object System.Windows.Forms.ToolStripMenuItem "Stop $($svc.Label)"
    $restartSub = New-Object System.Windows.Forms.ToolStripMenuItem "Restart $($svc.Label)"

    $svcName = $svc.Name
    $startSub.Add_Click({ Invoke-ServiceControl -Action "start" -Names @($using:svcName) }.GetNewClosure())
    $stopSub.Add_Click({ Invoke-ServiceControl -Action "stop" -Names @($using:svcName) }.GetNewClosure())
    $restartSub.Add_Click({ Invoke-ServiceControl -Action "restart" -Names @($using:svcName) }.GetNewClosure())

    $mi.DropDownItems.Add($startSub) | Out-Null
    $mi.DropDownItems.Add($stopSub) | Out-Null
    $mi.DropDownItems.Add($restartSub) | Out-Null
    $Menu.Items.Add($mi) | Out-Null
    $ServiceMenuItems[$svc.Name] = $mi
    $ServiceControls[$svc.Name] = @($startSub, $stopSub)
}

$Menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null
$StartAllItem = New-Object System.Windows.Forms.ToolStripMenuItem "Start All Services"
$StopAllItem = New-Object System.Windows.Forms.ToolStripMenuItem "Stop All Services"
$StartAllItem.Add_Click({ Invoke-ServiceControl -Action "start" -Names ($Services | ForEach-Object { $_.Name }) })
$StopAllItem.Add_Click({ Invoke-ServiceControl -Action "stop" -Names ($Services | ForEach-Object { $_.Name }) })
$Menu.Items.Add($StartAllItem) | Out-Null
$Menu.Items.Add($StopAllItem) | Out-Null

$Menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null
$RefreshItem = New-Object System.Windows.Forms.ToolStripMenuItem "Refresh Status"
$QuitItem = New-Object System.Windows.Forms.ToolStripMenuItem "Quit Tray"
$Menu.Items.Add($RefreshItem) | Out-Null
$Menu.Items.Add($QuitItem) | Out-Null
$NotifyIcon.ContextMenuStrip = $Menu
$NotifyIcon.Add_DoubleClick({ $Form.Show(); $Form.Activate() })

function Update-TrayStatus {
    $running = 0
    $disabledCount = 0

    foreach ($svc in $Services) {
        $s = Get-Service -Name $svc.Name -ErrorAction SilentlyContinue
        $startSub, $stopSub = $ServiceControls[$svc.Name]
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

        $glyph = if ($isRunning) { [char]0x25CF } else { [char]0x25CB }
        $ServiceMenuItems[$svc.Name].Text = "$glyph $($svc.Label) — $human"
        $startSub.Enabled = -not $isRunning
        $stopSub.Enabled = $isRunning

        $row.Pic.Image = New-ServiceLogoBitmap -SvcName $svc.Name -BrandColor $row.Color -HumanState $human
        $row.State.Text = $human
        $row.State.ForeColor = switch ($human) {
            "Running" { [System.Drawing.Color]::FromArgb(34, 197, 94) }
            "Stopped" { [System.Drawing.Color]::FromArgb(234, 179, 8) }
            default   { [System.Drawing.Color]::FromArgb(161, 161, 170) }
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

$RefreshItem.Add_Click({ Update-TrayStatus })
$QuitItem.Add_Click({
    $NotifyIcon.Visible = $false
    [System.Windows.Forms.Application]::Exit()
})

$Timer = New-Object System.Windows.Forms.Timer
$Timer.Interval = 5000
$Timer.Add_Tick({ Update-TrayStatus })
$Timer.Start()

Update-TrayStatus
[System.Windows.Forms.Application]::Run()

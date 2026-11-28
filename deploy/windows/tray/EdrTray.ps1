<#
.SYNOPSIS
    Unified Wazuh + Fibratus + Windows Defender System Tray Status Indicator.
.DESCRIPTION
    Monitors WazuhSvc, Fibratus, and WinDefend services using built-in .NET
    System.Windows.Forms.NotifyIcon (no external dependencies required).
    - Green check:      All 3 services Running
    - Yellow caution:   1 or 2 services Running
    - Red exclamation:  0 services Running (while enabled)
    - Gray disabled:    All 3 services Disabled
#>
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$Services = @(
    @{ Name = "WazuhSvc";  Label = "Wazuh Agent" },
    @{ Name = "Fibratus";  Label = "Fibratus EDR" },
    @{ Name = "WinDefend"; Label = "Windows Defender" }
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

$Icons = @{
    ok       = New-StatusIcon "ok"
    warn     = New-StatusIcon "warn"
    error    = New-StatusIcon "error"
    disabled = New-StatusIcon "disabled"
}

$NotifyIcon = New-Object System.Windows.Forms.NotifyIcon
$NotifyIcon.Visible = $true
$NotifyIcon.Text = "Wazuh + Fibratus + Defender"

$Menu = New-Object System.Windows.Forms.ContextMenuStrip
$AgentStatusItem = New-Object System.Windows.Forms.ToolStripMenuItem "Agent Status: Checking..."
$AgentStatusItem.Enabled = $false
$Menu.Items.Add($AgentStatusItem) | Out-Null
$Menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

$ServiceMenuItems = @{}
foreach ($svc in $Services) {
    $mi = New-Object System.Windows.Forms.ToolStripMenuItem "$($svc.Label): checking..."
    $mi.Enabled = $false
    $Menu.Items.Add($mi) | Out-Null
    $ServiceMenuItems[$svc.Name] = $mi
}

$Menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null
$RefreshItem = New-Object System.Windows.Forms.ToolStripMenuItem "Refresh Status"
$QuitItem = New-Object System.Windows.Forms.ToolStripMenuItem "Quit Tray"
$Menu.Items.Add($RefreshItem) | Out-Null
$Menu.Items.Add($QuitItem) | Out-Null
$NotifyIcon.ContextMenuStrip = $Menu

function Update-TrayStatus {
    $running = 0
    $disabledCount = 0

    foreach ($svc in $Services) {
        $s = Get-Service -Name $svc.Name -ErrorAction SilentlyContinue
        if ($null -eq $s) {
            $ServiceMenuItems[$svc.Name].Text = "o $($svc.Label): not installed"
            $disabledCount++
            continue
        }
        $startType = $s.StartType.ToString()
        if ($startType -eq "Disabled") { $disabledCount++ }
        if ($s.Status -eq "Running") {
            $running++
            $glyph = [char]0x25CF
        } else {
            $glyph = [char]0x25CB
        }
        $ServiceMenuItems[$svc.Name].Text = "$glyph $($svc.Label): $($s.Status) ($startType)"
    }

    if ($disabledCount -eq $Services.Count) {
        $AgentStatusItem.Text = "Agent Status: Disabled"
        $NotifyIcon.Icon = $Icons["disabled"]
    } elseif ($running -eq $Services.Count) {
        $AgentStatusItem.Text = "Agent Status: Enabled"
        $NotifyIcon.Icon = $Icons["ok"]
    } elseif ($running -ge 1) {
        $AgentStatusItem.Text = "Agent Status: Enabled"
        $NotifyIcon.Icon = $Icons["warn"]
    } else {
        $AgentStatusItem.Text = "Agent Status: Enabled"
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

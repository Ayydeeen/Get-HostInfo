#Add parameter for destination report location
param (
    [CmdletBinding()]
    [string]$outFolder = ".\",
    [string]$ComputerName = $env:COMPUTERNAME
)

#Install necessary modules and set execution policy
#Set-ExecutionPolicy bypass -force

Write-Host("Script has begun execution.")

#NtObjectManager for enumerating processes and privilege tokens
Install-Module -Name NtObjectManager -Force -Confirm:$false
Import-Module NtObjectManager

Write-Host("NTObjectManager Imported Successfully.")
Write-Host("Beginning Info Gathering.")

#Begin Info Gathering

#Create Host Info dictionary
$HostInfo = [ordered]@{}

#Get timestamp
$Hostinfo.Timestamp = (Get-Date).ToUniversalTime().ToString("o")

#Get hostname
$HostInfo.Hostname = $env:COMPUTERNAME

#Get OS Info

#Save Windows info to variable to parse later
$WindowsOS = Get-CimInstance -ClassName Win32_OperatingSystem

#Create another dictionary to store OS info and grab contents from $WindowsOS
$HostInfo.OS = [ordered]@{
    Caption = $WindowsOS.Caption
    Version = $WindowsOS.Version
    BuildNumber = $WindowsOS.BuildNumber
    OSArchitecture = $WindowsOS.OSArchitecture
    InstallDate = $WindowsOS.InstallDate
    SerialNumber = $WindowsOS.SerialNumber
}

Write-Host("OS Info Gathered.")

#--------------------

#Get Running Processes, Integrity, and Privileges
$processes = @()

Write-Host ("Gathering Process Info. This may take time...")

Get-NtProcess | Sort-Object ProcessId | ForEach-Object {
    $p = $_
    $entry = [ordered]@{
        PID = $p.ProcessId
        ProcessName = $p.Name
        User = $null
        Integrity = $null
        Privileges = @()
        Openable = $false
        Error = $null
    }

    #Attempt to get the token for the process (may fail if protected)
    try {
        $tok = Get-NtToken -Process $p -ErrorAction Stop
        $entry.Openable = $true
        $entry.User = Format-NtToken $tok

        if ($tok.IntegrityLevel) { $entry.Integrity = $tok.IntegrityLevel }

        #Get privilege list
        $privs = Get-NtTokenPrivilege -Token $tok -ErrorAction silentlyContinue
        if ($privs) { $entry.Privileges = ($privs | Select-object Name, Attributes) }
    } catch {
        #Incase of error, check if token is accessible
        try {
            $acc = Get-AccessibleToken -ProcessIds $p.ProcessId -ErrorAction SilentlyContinue
            if ($acc) {
                $entry.Openable = $true
                $entry.Error = "Accessible via Get-AccessibleToken (limited info)"
            } else {
                $entry.Error = $_.Exception.Message
            }
        } catch {
            $entry.Error = $_.Exception.Message
        }
    }
    $processes += [pscustomobject]$entry
}
$HostInfo.Processes = $processes

Write-Host("Process Info Gathered Successfully.")

#--------------------

#Get logged on users

#Get Active Sessions
$WindowsUsers = query user
if (-not $WindowsUsers) { $HostInfo.UserSessions = "null" }
else { $HostInfo.UserSessions = $WindowsUsers }

#--------------------

#Get previous users authentications via event 4624 for past 24 hours
$PreviousAuth = @()

#Gather and parse 4624 events from Security event log
try {
    $events = Get-WinEvent -FilterHashTable @{ LogName = 'Security'; Id = 4624; StartTime = ([DateTime]::Now.AddDays(-1)) } -errorAction SilentlyContinue
    foreach ($i in $events) {
        #Gather Account Name, SID, and time from event XML
        $xml = [xml]$i.ToXml()
        $datanodes = $xml.Event.EventData.Data
        $data = @{}
        foreach ($n in $dataNodes) { $data[$n.Name] = $n.'#text' }
        $PreviousAuth += [ordered]@{
            TimeGenerated = $i.TimeCreated.ToString("o")
            TargetUserName = $data['TargetUserName']
            TargetDomainName = $data['TargetDomainName']
            TargetSid = $data['TargetSid']
            LogonType = $data['LogonType']
            WorkstationName = $data['WorkstationName']
            IpAddress = $data['IpAddress']
            ProcessName = $data['ProcessName']
        }
    }
} catch {
    $PreviousAuth += [ordered]@{ Error = $_.Exception.Message }
}
$HostInfo.PreviousAuthentications = $PreviousAuth

Write-Host("Logons and Sessions Gathered Successfully.")

#--------------------

#Get Open Network Connections
$NetConnections = Get-NetTCPConnection
if (-not $NetConnections) { $HostInfo.NetConnections = "null" }
else { $HostInfo.NetConnections = $NetConnections }

#--------------------

#Get IP Addresses and Network Adapters
$interfaces = @()
$adapters = @()
try {
    Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object {
        $interfaces += [ordered]@{
            IPAddress = $_.IPAddress
            InterfaceIndex = $_.InterfaceIndex
            InterfaceAlias = $_.InterfaceAlias
            AddressFamily = $_.AddressFamily
            PrefixLength = $_.PrefixLength
            Type = $_.Type
        }
    }
    Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
        $adapters += [ordered]@{
            Name = $_.Name
            InterfaceDescription = $_.InterfaceDescription
            Status = $_.Status
            MacAddress = $_.MacAddress
            LinkSpeed = $_.LinkSpeed
        }
    }
} catch {
    $interfaces += [ordered]@{ Error = $_.Exception.Message }
    $adapters = @()
}
$hostInfo.IPAddresses = $interfaces
$hostInfo.NetworkAdapters = $adapters

Write-Host("IP Addresses and Network Adapter Info Gathered Successfully.")

#--------------------

#Get Installed Software
$software = get-package | select Name, Version | fl
if (-not $software) { $HostInfo.Software = "null" }
else { $HostInfo.Software = $software }

Write-Host("Software Packages Gathered Successfully.")

#--------------------

#Get Loaded Drivers
$drivers = (Get-CimInstance -ClassName Win32_SystemDriver -ErrorAction SilentlyContinue | Sort-Object -Property Name)
if (-not $drivers) { $HostInfo.Drivers = "null" }
else { $HostInfo.Drivers = $drivers }

Write-Host("Drivers Gathered Successsfully.")

#--------------------

#Get Loaded DLLs
$allProcs = @{}

Write-Host ("Gathering DLL Info. This may take time...")

Get-Process -ErrorAction SilentlyContinue | ForEach-Object { $allProcs[$_.Id] = $_ }

$dllCounts = @{}

foreach ($proc in $allProcs.Values) {
    try {
        foreach ($mod in $proc.Modules) {
            $dllPath = $mod.FileName
            if (-not $dllPath) { $dllPath = $mod.ModuleName }

            if ($dllPath) {
                if ($dllCounts.ContainsKey($dllPath)) {
                    $dllCounts[$dllPath] += 1
                } else {
                    $dllCounts[$dllPath] = 1
                }
            }
        }
    } catch {
        # Skip processes we can't access (e.g. protected/system)
        continue
    }
}

$HostInfo.LoadedDLLs = $dllCounts.GetEnumerator() | Sort-Object -Property Value -Descending | ForEach-Object {
    [ordered]@{
        File  = $_.Key
        Count = $_.Value
    }
}

Write-Host("Loaded DLLs Gathered Successfully.")

#-----------------

Write-Host("")

#Write Output and Files
# Create filename base
$timestamp = $Hostinfo.Timestamp -replace "[:]", "-"
$baseName = "host-collection-$($HostInfo.Hostname)-$timestamp"
$textPath = Join-Path -Path $OutFolder -ChildPath "$baseName.txt"

# Build clean text summary (full output)
$textOut = @()
$textOut += "===== Host Collection Summary ====="
$textOut += "Hostname: $($hostInfo.Hostname)"
$textOut += "Timestamp (UTC): $($hostInfo.Timestamp)"
$textOut += ""

$textOut += "===== OS Information ====="
$os = $hostInfo.OS
$textOut += "Caption       : $($os.Caption)"
$textOut += "Version       : $($os.Version)"
$textOut += "Build Number  : $($os.BuildNumber)"
$textOut += "Architecture  : $($os.OSArchitecture)"
$textOut += "Install Date  : $($os.InstallDate)"
$textOut += "Serial Number : $($os.SerialNumber)"
$textOut += ""

$textOut += "===== Running Processes ====="
foreach ($p in $hostInfo.Processes) {
    $textOut += "[$($p.PID)] $($p.ProcessName)"
    $textOut += "  User      : $($p.User)"
    $textOut += "  Integrity : $($p.Integrity)"
    $textOut += "  Openable  : $($p.Openable)"
    if ($p.Privileges.Count -gt 0) {
        $textOut += "  Privileges:"
        foreach ($priv in $p.Privileges) {
            $textOut += "    - $($priv.Name) [$($priv.Attributes)]"
        }
    }
    if ($p.Modules.Count -gt 0 -and $p.Modules[0] -isnot [string]) {
        $textOut += "  Modules:"
        foreach ($mod in $p.Modules) {
            $textOut += "    - $($mod.ModuleName): $($mod.FileName) [$($mod.FileVersionInfo)]"
        }
    } elseif ($p.Modules -is [System.Array]) {
        $textOut += "  Modules: ACCESS_DENIED_OR_PROTECTED_PROCESS"
    }
    if ($p.Error) {
        $textOut += "  Error     : $($p.Error)"
    }
    $textOut += ""
}

$textOut += "===== Logged-On Users ====="
if ($hostInfo.UserSessions -eq "null") {
    $textOut += "No active sessions found."
} else {
    $textOut += $hostInfo.UserSessions
}
$textOut += ""

$textOut += "===== Previous Authentications (Last 24h) ====="
if ($hostInfo.PreviousAuthentications.Count -eq 0) {
    $textOut += "No logon events found."
} else {
    foreach ($auth in $hostInfo.PreviousAuthentications) {
        $textOut += "$($auth.TimeGenerated) - $($auth.TargetUserName)@$($auth.TargetDomainName) from $($auth.IpAddress) via $($auth.ProcessName) [LogonType: $($auth.LogonType)]"
    }
}
$textOut += ""

$textOut += "===== Network Connections ====="
if ($hostInfo.NetConnections -eq "null") {
    $textOut += "No active TCP connections found."
} else {
    foreach ($conn in $hostInfo.NetConnections) {
        $textOut += "$($conn.LocalAddress):$($conn.LocalPort) -> $($conn.RemoteAddress):$($conn.RemotePort) [$($conn.State)] - PID: $($conn.OwningProcess)"
    }
}
$textOut += ""

$textOut += "===== IP Addresses ====="
foreach ($ip in $hostInfo.IPAddresses) {
    $textOut += "$($ip.AddressFamily): $($ip.IPAddress) (Interface: $($ip.InterfaceAlias))"
}
$textOut += ""

$textOut += "===== Network Adapters ====="
foreach ($adapter in $hostInfo.NetworkAdapters) {
    $textOut += "$($adapter.Name) - $($adapter.InterfaceDescription)"
    $textOut += "  MAC        : $($adapter.MacAddress)"
    $textOut += "  Status     : $($adapter.Status)"
    $textOut += "  Link Speed : $($adapter.LinkSpeed)"
}
$textOut += ""

$textOut += "===== Installed Software ====="
if ($hostInfo.Software -eq "null") {
    $textOut += "No software found."
} else {
    $textOut += $HostInfo.Software
}
$textOut += ""

$textOut += "===== System Drivers ====="
if ($hostInfo.Drivers -eq "null") {
    $textOut += "No drivers found."
} else {
    foreach ($d in $hostInfo.Drivers) {
        $textOut += "$($d.Name) - State: $($d.State)"
    }
}
$textOut += ""

$textOut += "===== Loaded DLLs ======"
$textOut += $hostInfo.LoadedDLLs
$textOut += ""

# Write to file
$textOut | Out-File -FilePath $textPath -Encoding UTF8 -Force

# Output file path
Write-Host "Summary written to: $textPath"

# Final summary object
[pscustomobject]@{
    Host = $hostInfo.Hostname
    TimestampUTC = $hostInfo.Timestamp
    TextSummary = $textPath
    ProcessCount = $hostInfo.Processes.Count
    LoggedOnCount = $hostInfo.UserSessions.Count
    PrevLogonEvents = $hostInfo.PreviousAuthentications.Count
    NetworkConnections = $hostInfo.NetConnections.Count
    NetworkAdapters = $hostInfo.NetworkAdapters.Count
    IPAddresses = $hostInfo.IPAddresses.Count
    SoftwarePackages = $hostInfo.Software.Count
    Drivers = $hostInfo.Drivers.Count
    LoadedDLLs = $hostInfo.LoadedDLLs.Count
}

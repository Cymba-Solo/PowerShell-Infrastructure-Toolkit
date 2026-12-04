<#
.SYNOPSIS
Read-only SQL Server edition and processor topology inventory.
.NOTES
Portfolio adaptation of supplied Cores_to_CPU_Ratio.ps1.
Original authorship not established. No licensing-cost conclusions are made.
Requires Windows PowerShell, SQL connectivity and authorized CIM access.
#>
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][string[]]$SqlInstance)
foreach ($instance in $SqlInstance) {
    $connection = $null
    $command = $null
    $reader = $null
    try {
        $builder = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
        $builder.DataSource = $instance
        $builder.IntegratedSecurity = $true
        $builder.Encrypt = $true
        $builder.TrustServerCertificate = $false
        $builder.ConnectTimeout = 15
        $connection = New-Object System.Data.SqlClient.SqlConnection
        $connection.ConnectionString = $builder.ConnectionString
        $connection.Open()
        $command = $connection.CreateCommand()
        $command.CommandTimeout = 30
        $command.CommandText = "SELECT SERVERPROPERTY('Edition'), SERVERPROPERTY('ComputerNamePhysicalNetBIOS');"
        $reader = $command.ExecuteReader()
        if (-not $reader.Read()) { throw 'No SQL inventory row returned.' }
        $edition = [string]$reader.GetValue(0)
        $machine = [string]$reader.GetValue(1)
        $reader.Close()
        $cpu = @(Get-CimInstance Win32_Processor -ComputerName $machine -ErrorAction Stop)
        $model = Get-CimInstance Win32_ComputerSystem -ComputerName $machine -ErrorAction Stop
        if ($cpu.Count -eq 0) { throw 'No processor inventory returned.' }
        $cores = ($cpu | Measure-Object NumberOfCores -Sum).Sum
        [pscustomobject]@{
            Instance = $instance
            Computer = $machine
            Edition = $edition
            Model = $model.Model
            ProcessorRecords = $cpu.Count
            Cores = $cores
            CoresPerProcessor = [math]::Round($cores / $cpu.Count, 2)
            Status = 'Collected'
        }
    } catch {
        Write-Error -ErrorAction Continue "Inventory failed for ${instance}: $_"
    } finally {
        if ($reader) { $reader.Dispose() }
        if ($command) { $command.Dispose() }
        if ($connection) { $connection.Dispose() }
    }
}

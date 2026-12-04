<#
.SYNOPSIS
Measure HTTP response status, request duration and selected response headers.
.NOTES
AI-assisted adaptation of supplied Test-Website.ps1; original authorship unverified.
Use only authorized endpoints. Does not validate application functionality or TLS configuration.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][uri[]]$Uri,
    [ValidateRange(1,120)][int]$TimeoutSec = 15
)
foreach ($endpoint in $Uri) {
    if (-not $endpoint.IsAbsoluteUri -or $endpoint.Scheme -notin @('http','https') -or $endpoint.UserInfo) {
        Write-Error -ErrorAction Continue 'Use an absolute HTTP(S) URL without embedded credentials.'
        continue
    }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $status = $null
    $headers = $null
    $failure = $null
    try {
        $response = Invoke-WebRequest -Uri $endpoint -Method Head -UseBasicParsing -TimeoutSec $TimeoutSec -MaximumRedirection 5 -ErrorAction Stop
        $status = [int]$response.StatusCode
        $headers = $response.Headers
    } catch {
        $failure = $_.Exception.GetType().Name
        if ($_.Exception.Response) {
            $status = [int]$_.Exception.Response.StatusCode
            $headers = $_.Exception.Response.Headers
        }
    } finally { $timer.Stop() }
    $missing = if ($headers) {
        @('X-Content-Type-Options','Content-Security-Policy','Referrer-Policy' | Where-Object { -not $headers[$_] }) -join ', '
    } else { 'Not assessed' }
    [pscustomobject]@{
        Endpoint = $endpoint.GetLeftPart([System.UriPartial]::Path)
        StatusCode = $status
        ElapsedMs = $timer.ElapsedMilliseconds
        MissingHeaders = $missing
        Result = if ($null -ne $status -and $status -ge 200 -and $status -lt 300 -and -not $failure) { 'HTTP success' } else { 'Review' }
        ErrorType = $failure
    }
}

$base = "http://localhost:5000"
$ts = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$devEmail = "dev$ts@test.com"
$adminEmail = "admin$ts@test.com"
$pass = "test1234"

function Step($name) { Write-Host "`n=== $name ===" -ForegroundColor Cyan }

try {
  Step "Register developer"
  $regDev = Invoke-RestMethod -Uri "$base/api/auth/register" -Method POST -Body (@{
    name = "Dev User"; email = $devEmail; password = $pass; role = "developer"
  } | ConvertTo-Json) -ContentType "application/json"
  Write-Host "OK: $($regDev.user.email)"

  Step "Register admin"
  $regAdmin = Invoke-RestMethod -Uri "$base/api/auth/register" -Method POST -Body (@{
    name = "Admin User"; email = $adminEmail; password = $pass; role = "admin"
  } | ConvertTo-Json) -ContentType "application/json"
  Write-Host "OK: $($regAdmin.user.email)"

  Step "Login developer"
  $login = Invoke-RestMethod -Uri "$base/api/auth/login" -Method POST -Body (@{
    email = $devEmail; password = $pass
  } | ConvertTo-Json) -ContentType "application/json"
  $h = @{ Authorization = "Bearer $($login.token)" }
  Write-Host "OK: token received"

  Step "Create project"
  $project = Invoke-RestMethod -Uri "$base/api/projects" -Method POST -Headers $h -Body (@{
    name = "Test App $ts"; description = "E2E test"; techStack = @("React", "Node")
  } | ConvertTo-Json) -ContentType "application/json"
  Write-Host "OK: project $($project._id)"

  Step "Add dependencies"
  Invoke-RestMethod -Uri "$base/api/projects/$($project._id)/dependencies" -Method POST -Headers $h -Body (@{
    name = "lodash"; version = "4.17.21"
  } | ConvertTo-Json) -ContentType "application/json" | Out-Null
  Write-Host "OK: lodash added"

  Step "Run scan"
  $scan = Invoke-RestMethod -Uri "$base/api/scan/$($project._id)" -Method POST -Headers $h
  Write-Host "OK: scan $($scan.scan._id) - $($scan.scan.totalCVEs) CVEs, risk $($scan.scan.riskScore)"

  Step "Get scan results"
  $results = Invoke-RestMethod -Uri "$base/api/scan/$($scan.scan._id)" -Method GET -Headers $h
  Write-Host "OK: $($results.cves.Count) CVE records"

  Step "Dashboard"
  $dash = Invoke-RestMethod -Uri "$base/api/dashboard/$($scan.scan._id)" -Method GET -Headers $h
  Write-Host "OK: $($dash.projectName) risk $($dash.riskScore)"

  Step "Generate report (PDF)"
  $pdf = Invoke-WebRequest -Uri "$base/api/reports/$($scan.scan._id)" -Method POST -Headers $h
  Write-Host "OK: PDF $($pdf.RawContentLength) bytes, type $($pdf.Headers.'Content-Type')"

  Step "Login admin"
  $adminLogin = Invoke-RestMethod -Uri "$base/api/auth/login" -Method POST -Body (@{
    email = $adminEmail; password = $pass
  } | ConvertTo-Json) -ContentType "application/json"
  $ah = @{ Authorization = "Bearer $($adminLogin.token)" }
  Write-Host "OK: admin $($adminLogin.user.role)"

  Step "Get all users"
  $users = Invoke-RestMethod -Uri "$base/api/users" -Method GET -Headers $ah
  Write-Host "OK: $($users.Count) users"

  Step "Audit log"
  $audit = Invoke-RestMethod -Uri "$base/api/audit" -Method GET -Headers $ah
  Write-Host "OK: $($audit.Count) audit entries"

  Write-Host "`nALL TESTS PASSED" -ForegroundColor Green
} catch {
  Write-Host "`nTEST FAILED: $($_.Exception.Message)" -ForegroundColor Red
  if ($_.ErrorDetails.Message) { Write-Host $_.ErrorDetails.Message }
  exit 1
}

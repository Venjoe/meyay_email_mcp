<#
.SYNOPSIS
  Create or update a dedicated Entra app that can use ONE mailbox, and nothing else.

.DESCRIPTION
  No Microsoft Graph permission is granted in Entra ID: such a grant is tenant-wide.
  Mail.ReadWrite and Mail.Send come only from Exchange Online RBAC for Applications,
  limited by a management scope that matches the target mailbox's immutable object ID.
  Safe to re-run. The app keeps exactly one certificate: the one passed in. It is installed
  after all checks, but before any mailbox access is granted or awaited, so that no older
  certificate gains it. From then on the server needs the new private key.

  Sign in to Azure CLI first, as an administrator who may register applications:
    az login --tenant <TenantId> --allow-no-subscriptions

.PARAMETER ConnectScript
  Optional script that signs in to Exchange Online (called with -Service Exchange and
  -Tenant <Alias>). Without it, an Exchange administrator signs in interactively.

.EXAMPLE
  ./provision-m365-app.ps1 -Alias work -Mailbox you@example.com -TenantId <guid> -CertPath work.crt.pem
#>
param(
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9_-]+$')][string]$Alias,
    [Parameter(Mandatory)][string]$Mailbox,
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][string]$CertPath,
    [string]$ConnectScript
)
$ErrorActionPreference = 'Stop'
$graph = 'https://graph.microsoft.com/v1.0'
$name = "email-mcp-server-$Alias"

function Invoke-WithRetry([scriptblock]$Action, [int]$Tries = 10) {
    for ($i = 1; ; $i++) {
        try { return & $Action } catch {
            # New directory objects take a while to replicate.
            if ($i -ge $Tries) { throw }
            Start-Sleep -Seconds 6
        }
    }
}

$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem((Get-Content $CertPath -Raw))
if ($cert.HasPrivateKey) { throw 'Pass the public certificate only.' }

$token = az account get-access-token --tenant $TenantId --resource-type ms-graph --query accessToken -o tsv
if ($LASTEXITCODE -ne 0 -or -not $token) { throw "Run: az login --tenant $TenantId --allow-no-subscriptions" }
Connect-MgGraph -AccessToken (ConvertTo-SecureString $token -AsPlainText -Force) -NoWelcome
$token = $null
try {
    if ($ConnectScript) {
        & $ConnectScript -Tenant $Alias -Service Exchange | Out-Null
    } else {
        Connect-ExchangeOnline -ShowBanner:$false
    }
    if ([guid](Invoke-MgGraphRequest GET "$graph/organization?`$select=id").value[0].id -ne $TenantId) { throw 'Graph is signed in to a different tenant.' }
    if ([guid](Get-ConnectionInformation | Where-Object State -eq 'Connected' | Select-Object -Last 1).TenantID -ne $TenantId) {
        throw 'Exchange Online is signed in to a different tenant.'
    }

    # Names the properties it needs and fails if one is missing, so that no check passes on absent data.
    function Get-GraphObject([string]$Path, [string[]]$Properties) {
        $object = Invoke-MgGraphRequest GET "$graph/${Path}?`$select=$($Properties -join ',')"
        foreach ($property in $Properties) {
            if (-not $object.ContainsKey($property)) { throw "Microsoft Graph did not return $property of $Path." }
        }
        $object
    }

    # --- Entra app, certificate, service principal ---
    $found = @((Invoke-MgGraphRequest GET "$graph/applications?`$filter=displayName eq '$name'").value)
    if ($found.Count -gt 1) { throw "More than one app is named $name." }
    $app = $found | Select-Object -First 1
    if (-not $app) {
        $app = Invoke-MgGraphRequest POST "$graph/applications" -Body (@{ displayName = $name; signInAudience = 'AzureADMyOrg' } | ConvertTo-Json)
    }
    $app = Invoke-WithRetry { Get-GraphObject "applications/$($app.id)" 'id', 'appId', 'requiredResourceAccess', 'passwordCredentials', 'keyCredentials' }
    if (@($app.requiredResourceAccess).Count -gt 0) { throw "$name requests Entra API permissions; remove them first." }
    # Anyone holding another credential of this app would gain the mailbox access granted below.
    $federated = @((Invoke-WithRetry { Invoke-MgGraphRequest GET "$graph/applications/$($app.id)/federatedIdentityCredentials" }).value)
    if (@($app.passwordCredentials | Where-Object { $_ }).Count -gt 0 -or $federated.Count -gt 0) {
        throw "$name has client secrets or federated credentials; remove them first."
    }
    $oldCerts = @($app.keyCredentials | Where-Object { $_ } | ForEach-Object {
        if ($_.key) { [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($_.key)).Thumbprint }
        else { "unknown ($($_.displayName))" }
    })
    if ($oldCerts.Count -gt 1) { throw "$name has more than one certificate; remove those you do not recognize first: $($oldCerts -join ', ')" }
    if ($oldCerts.Count -eq 1 -and $oldCerts[0] -ne $cert.Thumbprint) {
        # stderr, as stdout carries the JSON result
        [Console]::Error.WriteLine("Replacing certificate $($oldCerts[0]) of $name.")
    }
    $credential = @{
        type = 'AsymmetricX509Cert'; usage = 'Verify'; displayName = $cert.Subject
        key = [Convert]::ToBase64String($cert.RawData)
        startDateTime = $cert.NotBefore.ToUniversalTime().ToString('o'); endDateTime = $cert.NotAfter.ToUniversalTime().ToString('o')
    }

    $sp = (Invoke-MgGraphRequest GET "$graph/servicePrincipals?`$filter=appId eq '$($app.appId)'").value | Select-Object -First 1
    if (-not $sp) {
        $sp = Invoke-WithRetry { Invoke-MgGraphRequest POST "$graph/servicePrincipals" -Body (@{ appId = $app.appId } | ConvertTo-Json) }
    }
    $sp = Invoke-WithRetry { Get-GraphObject "servicePrincipals/$($sp.id)" 'id', 'passwordCredentials', 'keyCredentials' }
    if (@(@($sp.passwordCredentials) + @($sp.keyCredentials) | Where-Object { $_ }).Count -gt 0) {
        throw "The service principal of $name has credentials of its own; remove them first."
    }
    $grants = @((Invoke-WithRetry { Invoke-MgGraphRequest GET "$graph/servicePrincipals/$($sp.id)/appRoleAssignments" }).value)
    if ($grants.Count -gt 0) { throw "$name already holds tenant-wide Entra permissions; remove them first." }

    # --- Exchange RBAC limited to one mailbox ---
    $target = Get-EXOMailbox -Identity $Mailbox
    $filter = "ExternalDirectoryObjectId -eq '$($target.ExternalDirectoryObjectId)'"
    $matched = @(Get-Recipient -Filter $filter -ResultSize 5)
    if ($matched.Count -ne 1 -or $matched[0].PrimarySmtpAddress -ne $target.PrimarySmtpAddress) { throw 'The mailbox filter does not match exactly one mailbox.' }

    if (-not (Get-ServicePrincipal | Where-Object AppId -eq $app.appId)) {
        Invoke-WithRetry { New-ServicePrincipal -AppId $app.appId -ObjectId $sp.id -DisplayName $name } | Out-Null
    }
    $scope = Get-ManagementScope | Where-Object Name -eq $name
    if (-not $scope) {
        New-ManagementScope -Name $name -RecipientRestrictionFilter $filter | Out-Null
    } elseif ($scope.RecipientFilter -ne $filter) {
        throw "Management scope $name exists with a different filter: $($scope.RecipientFilter)"
    }
    # Exchange grants add up, so a single wider one would undo the limit to this mailbox. This lists
    # every grant this service principal holds, whatever the assignments are called.
    $roles = 'Application Mail.ReadWrite', 'Application Mail.Send'
    function Get-CheckedRole {
        $held = @(Test-ServicePrincipalAuthorization -Identity $sp.id -Resource $Mailbox | Where-Object { $_ })
        $other = @($held | Where-Object {
            $_.RoleName -notin $roles -or $_.ScopeType -ne 'CustomRecipientScope' -or $_.AllowedResourceScope -ne $name
        })
        if ($other.Count -gt 0) {
            $list = ($other | ForEach-Object { "$($_.RoleName) scope=$($_.AllowedResourceScope)" }) -join '; '
            throw "$name holds other Exchange permissions; remove them first: $list"
        }
        $held
    }
    $held = @(Invoke-WithRetry { Get-CheckedRole })

    # Before granting or waiting: a role that is new, or not in effect yet, must not reach an older certificate.
    Invoke-WithRetry { Invoke-MgGraphRequest PATCH "$graph/applications/$($app.id)" -Body (@{ keyCredentials = @($credential) } | ConvertTo-Json -Depth 5) } | Out-Null

    foreach ($role in $roles | Where-Object { $_ -notin $held.RoleName }) {
        # Fails if another app already uses the name, for example after this app was deleted and recreated.
        $assignment = "$name-$($role -replace '^Application ', '')"
        Invoke-WithRetry { New-ManagementRoleAssignment -Name $assignment -Role $role -App $sp.id -CustomResourceScope $name } | Out-Null
    }
    $held = @(Invoke-WithRetry {
        $now = @(Get-CheckedRole)
        foreach ($role in $roles) {
            if (-not ($now | Where-Object { $_.RoleName -eq $role -and "$($_.InScope)" -eq 'True' })) { throw "$role does not apply to $Mailbox yet." }
        }
        $now
    })

    [ordered]@{
        alias = $Alias; mailbox = $target.PrimarySmtpAddress; tenantId = "$TenantId"; clientId = $app.appId
        certThumbprint = $cert.Thumbprint; certExpires = $cert.NotAfter.ToUniversalTime().ToString('u')
        entraPermissions = $grants.Count
        exchangeRoles = @($held | ForEach-Object { "$($_.RoleName) scope=$($_.AllowedResourceScope) inScope=$($_.InScope)" })
    } | ConvertTo-Json
} finally {
    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null
}

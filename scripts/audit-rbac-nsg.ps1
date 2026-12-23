[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SubscriptionId,

    [Parameter(Mandatory = $true)]
    [string]$ResourceGroupName,

    [Parameter(Mandatory = $false)]
    [string]$KeyVaultName
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ctx = Set-AzContext -SubscriptionId $SubscriptionId
Write-Host "Context -> Account: $($ctx.Account.Id) | Tenant: $($ctx.Tenant.Id) | Sub: $($ctx.Subscription.Id)"

Write-Host "`n=== Subscription RBAC Assignments ==="
Get-AzRoleAssignment -Scope "/subscriptions/$SubscriptionId" |
    Select-Object DisplayName, SignInName, ObjectType, RoleDefinitionName, Scope |
    Sort-Object RoleDefinitionName, DisplayName |
    Format-Table -AutoSize

$standingAdmins = Get-AzRoleAssignment -Scope "/subscriptions/$SubscriptionId" |
    Where-Object { $_.ObjectType -eq 'User' -and $_.RoleDefinitionName -in @('Owner', 'Contributor') }

if ($standingAdmins) {
    Write-Warning "Standing user Owner/Contributor assignments found. Confirm whether PIM Eligible fits better."
    $standingAdmins | Select-Object DisplayName, SignInName, RoleDefinitionName | Format-Table -AutoSize
}

Write-Host "`n=== NSG Inbound Rules Audit ($ResourceGroupName) ==="
$nsgs = Get-AzNetworkSecurityGroup -ResourceGroupName $ResourceGroupName -ErrorAction SilentlyContinue
if (-not $nsgs) {
    Write-Host "No NSGs found in $ResourceGroupName (expected after teardown)."
} else {
    foreach ($nsg in $nsgs) {
        $nsg.SecurityRules |
            Where-Object { $_.Direction -eq 'Inbound' } |
            Select-Object @{N='NSG';E={$nsg.Name}}, Name, Priority, Access, Protocol, SourceAddressPrefix, DestinationPortRange |
            Sort-Object Priority |
            Format-Table -AutoSize
    }
}

if ($KeyVaultName) {
    Write-Host "`n=== Key Vault Posture Check ($KeyVaultName) ==="
    $kv = Get-AzKeyVault -VaultName $KeyVaultName -ErrorAction SilentlyContinue
    if ($kv) {
        [PSCustomObject]@{
            VaultName               = $kv.VaultName
            EnableRbacAuthorization = $kv.EnableRbacAuthorization
            EnableSoftDelete        = $kv.EnableSoftDelete
            EnablePurgeProtection   = $kv.EnablePurgeProtection
            PublicNetworkAccess     = $kv.PublicNetworkAccess
        } | Format-List
    }
}

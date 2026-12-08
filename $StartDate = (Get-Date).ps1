$StartDate = (Get-Date).AddDays(-90) # Adjust up to 180 days (or 1 year with Audit Premium)
$EndDate   = Get-Date

$Operations = @(
    "Set-MailboxJunkEmailConfiguration",
    "New-TenantAllowBlockListItems",
    "Set-TenantAllowBlockListItems",
    "New-TenantAllowBlockListSpoofItems",
    "Set-HostedContentFilterPolicy",
    "Set-HostedConnectionFilterPolicy",
    "New-TransportRule",
    "Set-TransportRule"
)

Search-UnifiedAuditLog -StartDate $StartDate -EndDate $EndDate -Operations $Operations -ResultSize 5000 |
    Select-Object CreationDate, UserIds, Operations, AuditData |
    Export-Csv ".\Audit_6_ChangeHistory.csv" -NoTypeInformation

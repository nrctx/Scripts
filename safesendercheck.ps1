# 1. Per-Mailbox Safe Senders (Users & Shared Mailboxes)
Get-EXOMailbox -ResultSize Unlimited -PropertySets Minimum | ForEach-Object {
    $junk = Get-MailboxJunkEmailConfiguration -Identity $_.UserPrincipalName -ErrorAction SilentlyContinue
    if ($junk.TrustedSendersAndDomains.Count -gt 0 -or $junk.ContactsTrusted) {
        [PSCustomObject]@{
            MailboxOwner             = $_.DisplayName
            UserPrincipalName        = $_.UserPrincipalName
            RecipientTypeDetails     = $_.RecipientTypeDetails
            ContactsTrusted          = $junk.ContactsTrusted
            TrustedSendersAndDomains = ($junk.TrustedSendersAndDomains -join "; ")
        }
    }
} | Export-Csv ".\Audit_1_MailboxSafeSenders.csv" -NoTypeInformation

# 2. Tenant Allow/Block List (Domains, Addresses & Spoof Items)
Get-TenantAllowBlockListItems -Allow | Select-Object Value, ListType, Action, Notes, CreatedDate, ExpirationDate, LastModifiedDate |
    Export-Csv ".\Audit_2a_TABL_Allows.csv" -NoTypeInformation

Get-TenantAllowBlockListSpoofItems | Where-Object { $_.Action -eq "Allow" } |
    Select-Object SpoofedUser, SendingInfrastructure, SpoofType, Action, Notes, LastModifiedDate |
    Export-Csv ".\Audit_2b_TABL_SpoofAllows.csv" -NoTypeInformation

# 3. Anti-Spam Inbound Policies (Allowed Senders & Domains)
Get-HostedContentFilterPolicy | Select-Object Name, IsDefault, AllowedSenders, AllowedSenderDomains, WhenChanged, LastModifiedBy |
    Export-Csv ".\Audit_3_AntiSpamAllows.csv" -NoTypeInformation

# 4. Connection Filter IP Allow List
Get-HostedConnectionFilterPolicy | Select-Object Name, IPAllowList, EnableSafeList, WhenChanged |
    Export-Csv ".\Audit_4_ConnectionFilterIPs.csv" -NoTypeInformation

# 5. Mail Flow (Transport) Rules Bypassing Spam Filtering (SCL = -1)
Get-TransportRule | Where-Object { $_.SetSCL -eq -1 -or $_.State -eq "Enabled" } |
    Select-Object Name, State, Priority, SetSCL, From, FromAddressContainsWords, SenderDomainIs, SenderIpRanges, WhenChanged, Description |
    Export-Csv ".\Audit_5_TransportRules.csv" -NoTypeInformation

using NetPenToolkit.Core.Abstractions;
using NetPenToolkit.Core.Models;
using Novell.Directory.Ldap;

namespace NetPenToolkit.Modules.DirectoryServices;

public sealed class LightweightDirectoryAccessProtocolEnumerationModule : ICredentialTestableProtocolModule
{
    public string ProtocolName => "LightweightDirectoryAccessProtocol";

    public int DefaultPortNumber => 389;

    public Task<ServiceBannerInformation> CaptureServiceBannerAsync(
        NetworkTargetDefinition targetDefinition,
        CancellationToken cancellationToken)
    {
        using var ldapConnection = new LdapConnection();

        try
        {
            ldapConnection.Connect(targetDefinition.HostNameOrAddress, targetDefinition.PortNumber);

            var rootDirectoryServerEntry = ldapConnection.Read(
                string.Empty,
                new[] { "vendorName", "vendorVersion", "supportedLDAPVersion", "namingContexts" });

            var vendorNameAttribute = rootDirectoryServerEntry.GetAttribute("vendorName");
            var vendorVersionAttribute = rootDirectoryServerEntry.GetAttribute("vendorVersion");

            return Task.FromResult(new ServiceBannerInformation
            {
                HostNameOrAddress = targetDefinition.HostNameOrAddress,
                PortNumber = targetDefinition.PortNumber,
                RawBannerText = $"{vendorNameAttribute?.StringValue} {vendorVersionAttribute?.StringValue}".Trim(),
                InferredProductName = vendorNameAttribute?.StringValue,
                InferredVersionText = vendorVersionAttribute?.StringValue
            });
        }
        catch (LdapException)
        {
            return Task.FromResult(new ServiceBannerInformation
            {
                HostNameOrAddress = targetDefinition.HostNameOrAddress,
                PortNumber = targetDefinition.PortNumber,
                RawBannerText = null
            });
        }
        finally
        {
            if (ldapConnection.Connected)
            {
                ldapConnection.Disconnect();
            }
        }
    }

    public Task<CredentialAttemptResult> AttemptAuthenticationAsync(
        NetworkTargetDefinition targetDefinition,
        string userName,
        string password,
        CancellationToken cancellationToken)
    {
        using var ldapConnection = new LdapConnection();

        try
        {
            ldapConnection.Connect(targetDefinition.HostNameOrAddress, targetDefinition.PortNumber);
            ldapConnection.Bind(userName, password);

            return Task.FromResult(new CredentialAttemptResult
            {
                HostNameOrAddress = targetDefinition.HostNameOrAddress,
                ProtocolName = ProtocolName,
                AttemptedUserName = userName,
                AttemptedPassword = password,
                WasAuthenticationSuccessful = ldapConnection.Bound
            });
        }
        catch (LdapException ldapException)
        {
            return Task.FromResult(new CredentialAttemptResult
            {
                HostNameOrAddress = targetDefinition.HostNameOrAddress,
                ProtocolName = ProtocolName,
                AttemptedUserName = userName,
                AttemptedPassword = password,
                WasAuthenticationSuccessful = false,
                FailureReason = ldapException.LdapErrorMessage ?? "BindRejected"
            });
        }
        finally
        {
            if (ldapConnection.Connected)
            {
                ldapConnection.Disconnect();
            }
        }
    }

    public async Task<IReadOnlyList<DirectoryEntryRecord>> EnumerateDirectoryEntriesAsync(
        NetworkTargetDefinition targetDefinition,
        string baseDistinguishedName,
        string searchFilterText,
        string? bindUserName,
        string? bindPassword,
        CancellationToken cancellationToken)
    {
        using var ldapConnection = new LdapConnection();
        var directoryEntryRecordList = new List<DirectoryEntryRecord>();

        await Task.Run(() =>
        {
            ldapConnection.Connect(targetDefinition.HostNameOrAddress, targetDefinition.PortNumber);

            if (!string.IsNullOrEmpty(bindUserName))
            {
                ldapConnection.Bind(bindUserName, bindPassword);
            }

            var searchResults = ldapConnection.Search(
                baseDistinguishedName,
                LdapConnection.ScopeSub,
                searchFilterText,
                null,
                false);

            while (searchResults.HasMore())
            {
                LdapEntry? currentEntry;

                try
                {
                    currentEntry = searchResults.Next();
                }
                catch (LdapReferralException)
                {
                    continue;
                }

                if (currentEntry is null)
                {
                    continue;
                }

                var attributeValuesByName = new Dictionary<string, IReadOnlyList<string>>();
                var attributeSet = currentEntry.GetAttributeSet();

                foreach (LdapAttribute attribute in attributeSet)
                {
                    attributeValuesByName[attribute.Name] = attribute.StringValueArray;
                }

                directoryEntryRecordList.Add(new DirectoryEntryRecord
                {
                    DistinguishedName = currentEntry.Dn,
                    AttributeValuesByName = attributeValuesByName
                });
            }

            if (ldapConnection.Connected)
            {
                ldapConnection.Disconnect();
            }
        }, cancellationToken);

        return directoryEntryRecordList;
    }
}

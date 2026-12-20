using NetPenToolkit.Core.Models;

namespace NetPenToolkit.Core.Abstractions;

public interface IProtocolTestModule
{
    string ProtocolName { get; }

    int DefaultPortNumber { get; }

    Task<ServiceBannerInformation> CaptureServiceBannerAsync(
        NetworkTargetDefinition targetDefinition,
        CancellationToken cancellationToken);
}

public interface ICredentialTestableProtocolModule : IProtocolTestModule
{
    Task<CredentialAttemptResult> AttemptAuthenticationAsync(
        NetworkTargetDefinition targetDefinition,
        string userName,
        string password,
        CancellationToken cancellationToken);
}

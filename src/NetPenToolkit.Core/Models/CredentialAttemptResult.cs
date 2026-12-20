namespace NetPenToolkit.Core.Models;

public sealed class CredentialAttemptResult
{
    public required string HostNameOrAddress { get; init; }

    public required string ProtocolName { get; init; }

    public required string AttemptedUserName { get; init; }

    public required string AttemptedPassword { get; init; }

    public required bool WasAuthenticationSuccessful { get; init; }

    public string? FailureReason { get; init; }

    public DateTimeOffset AttemptTimestamp { get; init; } = DateTimeOffset.UtcNow;
}

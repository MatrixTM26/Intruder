namespace NetPenToolkit.Core.Models;

public sealed class NetworkTargetDefinition
{
    public required string HostNameOrAddress { get; init; }

    public int PortNumber { get; init; }

    public string? InterfaceName { get; init; }

    public TimeSpan ConnectionTimeout { get; init; } = TimeSpan.FromSeconds(5);
}

namespace NetPenToolkit.Core.Abstractions;

public interface ICredentialDictionaryProvider
{
    IAsyncEnumerable<string> ReadUserNameCandidatesAsync(CancellationToken cancellationToken);

    IAsyncEnumerable<string> ReadPasswordCandidatesAsync(CancellationToken cancellationToken);
}

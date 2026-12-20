using NetPenToolkit.Core.Abstractions;

namespace NetPenToolkit.Core.Services;

public sealed class FileBasedCredentialDictionaryProvider : ICredentialDictionaryProvider
{
    private readonly string _userNameWordListFilePath;
    private readonly string _passwordWordListFilePath;

    public FileBasedCredentialDictionaryProvider(string userNameWordListFilePath, string passwordWordListFilePath)
    {
        _userNameWordListFilePath = userNameWordListFilePath;
        _passwordWordListFilePath = passwordWordListFilePath;
    }

    public async IAsyncEnumerable<string> ReadUserNameCandidatesAsync(
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await foreach (var candidateLine in ReadNonEmptyLinesAsync(_userNameWordListFilePath, cancellationToken))
        {
            yield return candidateLine;
        }
    }

    public async IAsyncEnumerable<string> ReadPasswordCandidatesAsync(
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await foreach (var candidateLine in ReadNonEmptyLinesAsync(_passwordWordListFilePath, cancellationToken))
        {
            yield return candidateLine;
        }
    }

    private static async IAsyncEnumerable<string> ReadNonEmptyLinesAsync(
        string filePath,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
    {
        using var streamReader = new StreamReader(filePath);
        while (!streamReader.EndOfStream)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var currentLine = await streamReader.ReadLineAsync(cancellationToken);
            if (!string.IsNullOrWhiteSpace(currentLine))
            {
                yield return currentLine.Trim();
            }
        }
    }
}

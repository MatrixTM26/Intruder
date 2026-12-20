using NetPenToolkit.Core.Abstractions;
using NetPenToolkit.Core.Models;

namespace NetPenToolkit.Core.Services;

public sealed class CredentialDictionaryAttackEngine
{
    private readonly ICredentialDictionaryProvider _credentialDictionaryProvider;
    private readonly int _maximumConcurrentAttempts;
    private readonly TimeSpan _delayBetweenAttempts;

    public CredentialDictionaryAttackEngine(
        ICredentialDictionaryProvider credentialDictionaryProvider,
        int maximumConcurrentAttempts = 1,
        TimeSpan? delayBetweenAttempts = null)
    {
        _credentialDictionaryProvider = credentialDictionaryProvider;
        _maximumConcurrentAttempts = Math.Max(1, maximumConcurrentAttempts);
        _delayBetweenAttempts = delayBetweenAttempts ?? TimeSpan.FromMilliseconds(250);
    }

    public async Task<CredentialAttemptResult?> ExecuteAsync(
        ICredentialTestableProtocolModule credentialTestableProtocolModule,
        NetworkTargetDefinition targetDefinition,
        Action<CredentialAttemptResult> onEachAttemptCompleted,
        CancellationToken cancellationToken)
    {
        var userNameCandidateList = new List<string>();
        await foreach (var userNameCandidate in _credentialDictionaryProvider.ReadUserNameCandidatesAsync(cancellationToken))
        {
            userNameCandidateList.Add(userNameCandidate);
        }

        var passwordCandidateList = new List<string>();
        await foreach (var passwordCandidate in _credentialDictionaryProvider.ReadPasswordCandidatesAsync(cancellationToken))
        {
            passwordCandidateList.Add(passwordCandidate);
        }

        using var concurrencyThrottle = new SemaphoreSlim(_maximumConcurrentAttempts);
        CredentialAttemptResult? firstSuccessfulAttemptResult = null;
        var cancellationTokenSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        var pendingAttemptTaskList = new List<Task>();

        foreach (var userNameCandidate in userNameCandidateList)
        {
            foreach (var passwordCandidate in passwordCandidateList)
            {
                if (cancellationTokenSource.IsCancellationRequested)
                {
                    break;
                }

                await concurrencyThrottle.WaitAsync(cancellationTokenSource.Token);

                var attemptTask = RunSingleAttemptAsync(
                    credentialTestableProtocolModule,
                    targetDefinition,
                    userNameCandidate,
                    passwordCandidate,
                    onEachAttemptCompleted,
                    cancellationTokenSource,
                    concurrencyThrottle,
                    result => firstSuccessfulAttemptResult ??= result);

                pendingAttemptTaskList.Add(attemptTask);

                await Task.Delay(_delayBetweenAttempts, cancellationToken);
            }
        }

        await Task.WhenAll(pendingAttemptTaskList);

        return firstSuccessfulAttemptResult;
    }

    private static async Task RunSingleAttemptAsync(
        ICredentialTestableProtocolModule credentialTestableProtocolModule,
        NetworkTargetDefinition targetDefinition,
        string userNameCandidate,
        string passwordCandidate,
        Action<CredentialAttemptResult> onEachAttemptCompleted,
        CancellationTokenSource cancellationTokenSource,
        SemaphoreSlim concurrencyThrottle,
        Action<CredentialAttemptResult> recordSuccessfulAttempt)
    {
        try
        {
            var attemptResult = await credentialTestableProtocolModule.AttemptAuthenticationAsync(
                targetDefinition,
                userNameCandidate,
                passwordCandidate,
                cancellationTokenSource.Token);

            onEachAttemptCompleted(attemptResult);

            if (attemptResult.WasAuthenticationSuccessful)
            {
                recordSuccessfulAttempt(attemptResult);
                cancellationTokenSource.Cancel();
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            concurrencyThrottle.Release();
        }
    }
}

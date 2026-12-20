namespace NetPenToolkit.Cli;

public sealed class ParsedCommandLineArguments
{
    public required string CommandName { get; init; }

    public string? TargetHostNameOrAddress { get; init; }

    public int? PortNumber { get; init; }

    public int? StartingPortNumber { get; init; }

    public int? EndingPortNumber { get; init; }

    public string? InterfaceName { get; init; }

    public string? UserNameWordListFilePath { get; init; }

    public string? PasswordWordListFilePath { get; init; }

    public string? OutputReportFilePath { get; init; }

    public string? SubnetBaseAddress { get; init; }

    public string? BaseDistinguishedName { get; init; }

    public string? SearchFilterText { get; init; }
}

public static class CommandLineArgumentParser
{
    public static ParsedCommandLineArguments? Parse(string[] arguments)
    {
        if (arguments.Length == 0)
        {
            return null;
        }

        var commandName = arguments[0];
        var optionValueByName = new Dictionary<string, string>();

        for (var argumentIndex = 1; argumentIndex < arguments.Length; argumentIndex++)
        {
            var currentArgument = arguments[argumentIndex];
            if (!currentArgument.StartsWith("--"))
            {
                continue;
            }

            var optionName = currentArgument[2..];
            var optionValue = argumentIndex + 1 < arguments.Length && !arguments[argumentIndex + 1].StartsWith("--")
                ? arguments[++argumentIndex]
                : "true";

            optionValueByName[optionName] = optionValue;
        }

        return new ParsedCommandLineArguments
        {
            CommandName = commandName,
            TargetHostNameOrAddress = optionValueByName.GetValueOrDefault("target"),
            PortNumber = TryParseInteger(optionValueByName.GetValueOrDefault("port")),
            StartingPortNumber = TryParseInteger(optionValueByName.GetValueOrDefault("start-port")),
            EndingPortNumber = TryParseInteger(optionValueByName.GetValueOrDefault("end-port")),
            InterfaceName = optionValueByName.GetValueOrDefault("interface"),
            UserNameWordListFilePath = optionValueByName.GetValueOrDefault("user-list"),
            PasswordWordListFilePath = optionValueByName.GetValueOrDefault("password-list"),
            OutputReportFilePath = optionValueByName.GetValueOrDefault("output"),
            SubnetBaseAddress = optionValueByName.GetValueOrDefault("subnet"),
            BaseDistinguishedName = optionValueByName.GetValueOrDefault("base-dn"),
            SearchFilterText = optionValueByName.GetValueOrDefault("filter")
        };
    }

    private static int? TryParseInteger(string? inputText)
    {
        return int.TryParse(inputText, out var parsedValue) ? parsedValue : null;
    }
}

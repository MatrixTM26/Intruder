namespace NetPenToolkit.Core.Models;

public sealed class DirectoryEntryRecord
{
    public required string DistinguishedName { get; init; }

    public IReadOnlyDictionary<string, IReadOnlyList<string>> AttributeValuesByName { get; init; }
        = new Dictionary<string, IReadOnlyList<string>>();
}

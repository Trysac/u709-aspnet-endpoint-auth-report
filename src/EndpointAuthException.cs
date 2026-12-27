namespace Trysac.AspnetEndpointAuthReport;

/// <summary>Thrown by <see cref="EndpointAuthReport.AssertNoGaps"/> when findings remain.</summary>
public sealed class EndpointAuthException : Exception
{
    /// <summary>The findings that caused the exception.</summary>
    public IReadOnlyList<AuthFinding> Findings { get; }

    /// <summary>Creates an exception from the given findings.</summary>
    public EndpointAuthException(IEnumerable<AuthFinding> findings)
        : base(string.Join(Environment.NewLine, findings.Select(f => f.Message)))
    {
        Findings = findings.ToList();
    }
}

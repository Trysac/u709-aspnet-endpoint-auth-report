namespace Trysac.AspnetEndpointAuthReport;

/// <summary>A single endpoint method/route pair and its authorization data.</summary>
public sealed record EndpointAccess(
    string Method,
    string Route,
    AccessLevel Access,
    IReadOnlyList<string> Policies,
    IReadOnlyList<string> Roles,
    IReadOnlyList<string> Schemes);

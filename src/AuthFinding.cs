namespace Trysac.AspnetEndpointAuthReport;

/// <summary>A security finding produced by <see cref="EndpointAuthReport"/>.</summary>
public sealed record AuthFinding(string Code, string Message);

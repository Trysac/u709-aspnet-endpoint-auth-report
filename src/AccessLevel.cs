namespace Trysac.AspnetEndpointAuthReport;

/// <summary>Authorization state of an ASP.NET Core endpoint.</summary>
public enum AccessLevel
{
    /// <summary>Endpoint has AllowAnonymous metadata.</summary>
    Anonymous,
    /// <summary>Endpoint has explicit authorization metadata or policy.</summary>
    Protected,
    /// <summary>Endpoint has no explicit authorization metadata but the fallback policy applies.</summary>
    Fallback,
    /// <summary>Endpoint has no authorization metadata and no fallback policy.</summary>
    Open
}

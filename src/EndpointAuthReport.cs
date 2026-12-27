using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Trysac.AspnetEndpointAuthReport;

/// <summary>
/// Enumerates every ASP.NET Core endpoint in an <see cref="IServiceProvider"/> and reports
/// their authorization status.
/// </summary>
public sealed class EndpointAuthReport
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = false };

    private readonly List<EndpointAccess> _endpoints;
    private readonly List<AuthFinding> _findings;

    private EndpointAuthReport(List<EndpointAccess> endpoints, List<AuthFinding> findings)
    {
        _endpoints = endpoints;
        _findings = findings;
    }

    /// <summary>The endpoint rows, ordered by route and then HTTP method.</summary>
    public IReadOnlyList<EndpointAccess> Endpoints => _endpoints;

    /// <summary>Findings such as open endpoints, unregistered policies, and anonymous-vs-authorize conflicts.</summary>
    public IReadOnlyList<AuthFinding> Findings => _findings;

    /// <summary>Creates a report from the endpoint data sources registered in <paramref name="services"/>.</summary>
    public static EndpointAuthReport From(IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(services);
        var endpoints = CollectEndpoints(services, out var findings);
        return new EndpointAuthReport(endpoints, findings);
    }

    /// <summary>
    /// Throws <see cref="EndpointAuthException"/> unless every endpoint with <see cref="AccessLevel.Open"/>
    /// is present in <paramref name="allow"/> and every allowed entry matches an actual endpoint.
    /// </summary>
    public void AssertNoGaps(IEnumerable<string> allow)
    {
        ArgumentNullException.ThrowIfNull(allow);
        var parsedAllowed = new List<(string Method, string Route)>();
        var extraFindings = new List<AuthFinding>();

        foreach (var allowedEntry in allow)
        {
            var parts = allowedEntry.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 2 &&
                _endpoints.Any(e => Matches(e, parts[0], parts[1])))
            {
                parsedAllowed.Add((parts[0], parts[1]));
            }
            else
            {
                extraFindings.Add(new AuthFinding("EAR004", $"Allowed entry '{allowedEntry}' matches no endpoint."));
            }
        }

        var allowedMessages = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (method, route) in parsedAllowed)
        {
            foreach (var endpoint in _endpoints)
            {
                if (Matches(endpoint, method, route))
                {
                    allowedMessages.Add($"{endpoint.Method} {endpoint.Route} has no authorization");
                }
            }
        }

        var findings = _findings
            .Where(f => f.Code == "EAR001" && !allowedMessages.Contains(f.Message))
            .Concat(extraFindings)
            .ToList();

        if (findings.Count > 0)
        {
            throw new EndpointAuthException(findings);
        }
    }

    /// <summary>Serializes the endpoint rows to JSON.</summary>
    public string ToJson()
    {
        return JsonSerializer.Serialize(_endpoints, JsonOptions);
    }

    /// <summary>Returns a Markdown table with one row per endpoint.</summary>
    public string ToMarkdown()
    {
        var sb = new StringBuilder();
        sb.AppendLine("| Method | Route | Access | Policies | Roles | Schemes |");
        sb.AppendLine("|--------|-------|--------|----------|-------|---------|");
        foreach (var endpoint in _endpoints)
        {
            var route = endpoint.Route.Replace("|", "\\|", StringComparison.Ordinal);
            sb.AppendLine(CultureInfo.InvariantCulture, $"| {endpoint.Method} | {route} | {endpoint.Access} | {string.Join(", ", endpoint.Policies)} | {string.Join(", ", endpoint.Roles)} | {string.Join(", ", endpoint.Schemes)} |");
        }
        return sb.ToString().TrimEnd();
    }

    private static bool Matches(EndpointAccess endpoint, string method, string route)
    {
        return string.Equals(endpoint.Method, method, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(endpoint.Route, route, StringComparison.Ordinal);
    }

    private static bool IsPolicyRegistered(IAuthorizationPolicyProvider? policyProvider, string policy)
    {
        if (policyProvider is null)
        {
            return false;
        }
        var resolved = policyProvider.GetPolicyAsync(policy).GetAwaiter().GetResult();
        return resolved is not null;
    }

    private static List<EndpointAccess> CollectEndpoints(IServiceProvider services, out List<AuthFinding> findings)
    {
        var dataSources = new List<EndpointDataSource>(services.GetServices<EndpointDataSource>());
        var routeBuilderSources = services.GetService<IEndpointRouteBuilder>()?.DataSources ?? Array.Empty<EndpointDataSource>();
        dataSources.AddRange(routeBuilderSources);

        var rows = new List<EndpointAccess>();
        var findingsList = new List<AuthFinding>();
        var authOptions = services.GetService<IOptions<AuthorizationOptions>>();
        var fallbackPolicyExists = authOptions?.Value.FallbackPolicy != null;
        var policyProvider = services.GetService<IAuthorizationPolicyProvider>();
        var policyExists = new Dictionary<string, bool>(StringComparer.Ordinal);
        var seen = new HashSet<Endpoint>(ReferenceEqualityComparer.Instance);

        foreach (var dataSource in dataSources)
        {
            foreach (var endpoint in dataSource.Endpoints)
            {
                if (endpoint is not RouteEndpoint routeEndpoint || !seen.Add(endpoint))
                {
                    continue;
                }

                var methodMetadata = endpoint.Metadata.GetMetadata<HttpMethodMetadata>();
                IReadOnlyList<string> methods = methodMetadata?.HttpMethods is { Count: > 0 } declared
                    ? declared
                    : ["*"];

                var routeText = routeEndpoint.RoutePattern.RawText ?? routeEndpoint.RoutePattern.ToString() ?? string.Empty;
                var hasAllowAnonymous = endpoint.Metadata.GetMetadata<IAllowAnonymous>() != null;
                var authorizeDataList = endpoint.Metadata.GetOrderedMetadata<IAuthorizeData>().ToList();

                if (hasAllowAnonymous && authorizeDataList.Count > 0)
                {
                    foreach (var method in methods)
                    {
                        findingsList.Add(new AuthFinding("EAR002", $"Endpoint {method} {routeText} has both AllowAnonymous and authorization metadata; anonymous wins."));
                    }
                }

                AccessLevel access;
                if (hasAllowAnonymous)
                {
                    access = AccessLevel.Anonymous;
                }
                else if (authorizeDataList.Count > 0)
                {
                    access = AccessLevel.Protected;
                }
                else if (fallbackPolicyExists)
                {
                    access = AccessLevel.Fallback;
                }
                else
                {
                    access = AccessLevel.Open;
                }

                var policies = new List<string>();
                var roles = new List<string>();
                var schemes = new List<string>();

                if (authorizeDataList.Count > 0)
                {
                    foreach (var authData in authorizeDataList)
                    {
                        if (!string.IsNullOrWhiteSpace(authData.Policy))
                        {
                            var policy = authData.Policy!.Trim();
                            if (!policies.Contains(policy))
                            {
                                policies.Add(policy);
                            }
                            if (!policyExists.TryGetValue(policy, out var registered))
                            {
                                registered = IsPolicyRegistered(policyProvider, policy);
                                policyExists[policy] = registered;
                            }
                            if (!registered)
                            {
                                findingsList.Add(new AuthFinding("EAR003", $"Policy '{policy}' is not registered."));
                            }
                        }
                        if (!string.IsNullOrWhiteSpace(authData.Roles))
                        {
                            foreach (var role in authData.Roles!.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                            {
                                if (!roles.Contains(role))
                                {
                                    roles.Add(role);
                                }
                            }
                        }
                        if (!string.IsNullOrWhiteSpace(authData.AuthenticationSchemes))
                        {
                            foreach (var scheme in authData.AuthenticationSchemes!.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                            {
                                if (!schemes.Contains(scheme))
                                {
                                    schemes.Add(scheme);
                                }
                            }
                        }
                    }
                }

                foreach (var method in methods.OrderBy(m => m, StringComparer.Ordinal))
                {
                    var row = new EndpointAccess(
                        method,
                        routeText,
                        access,
                        policies.AsReadOnly(),
                        roles.AsReadOnly(),
                        schemes.AsReadOnly());
                    rows.Add(row);

                    if (access == AccessLevel.Open)
                    {
                        findingsList.Add(new AuthFinding("EAR001", $"{method} {routeText} has no authorization"));
                    }
                }
            }
        }

        rows = rows.OrderBy(r => r.Route, StringComparer.Ordinal)
                   .ThenBy(r => r.Method, StringComparer.Ordinal)
                   .ToList();

        findings = findingsList;
        return rows;
    }
}

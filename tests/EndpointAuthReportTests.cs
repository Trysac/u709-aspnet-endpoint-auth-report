using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace Trysac.AspnetEndpointAuthReport.Tests;

public sealed class EndpointAuthReportTests
{
    private static readonly JsonSerializerOptions ReadOptions = new() { PropertyNameCaseInsensitive = true };
    private static readonly string[] ExpectedRoles = ["Admin", "Editor"];
    private static readonly string[] ExpectedSchemes = ["Bearer", "Cookies"];
    private static readonly string[] AllowHealth = ["GET /health"];
    private static readonly string[] AllowNonexistent = ["GET /nonexistent"];
    private static readonly string[] AllowHealthAndMalformed = ["GET /health", "health"];

    private static async Task<WebApplication> BuildAppAsync(bool withFallback = false)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddAuthorization(options =>
        {
            options.AddPolicy("Admin", policy => policy.RequireRole("Administrator"));
            if (withFallback)
            {
                options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
            }
        });
        builder.Services.AddControllers().AddApplicationPart(typeof(TestController).Assembly);

        var app = builder.Build();

        app.MapGet("/health", () => "ok").AllowAnonymous();
        app.MapGet("/admin/users", () => "users");
        app.MapGet("/admin/users2", () => "users").RequireAuthorization();
        app.MapGet("/admin/users3", () => "users").RequireAuthorization("Admin");
        app.MapGet("/mixed", () => "mixed").RequireAuthorization().AllowAnonymous();
        app.MapGet("/withroles", () => "roles").WithMetadata(new AuthorizeAttribute
        {
            Roles = "Admin, Admin, Editor",
            AuthenticationSchemes = "Bearer, Cookies",
        });
        var group = app.MapGroup("/admin").RequireAuthorization("Admin");
        group.MapGet("/sub", () => "sub");
        app.MapGet("/nopolicy", () => "no").RequireAuthorization("Ghost");

        app.MapControllers();

        await app.StartAsync();
        return app;
    }

    private static async Task<WebApplication> BuildSingleRouteAppAsync(string route, bool allowAnonymous = true)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddAuthorization();
        var app = builder.Build();
        var endpoint = app.MapGet(route, () => "ok");
        if (allowAnonymous)
        {
            endpoint.AllowAnonymous();
        }
        await app.StartAsync();
        return app;
    }

    [Fact]
    public async Task FromListsEndpointsOrderedByRouteThenMethod()
    {
        await using var app = await BuildAppAsync();
        var report = EndpointAuthReport.From(app.Services);

        var endpoints = report.Endpoints;
        Assert.NotEmpty(endpoints);

        var expectedOrder = endpoints.OrderBy(e => e.Route, StringComparer.Ordinal)
                                     .ThenBy(e => e.Method, StringComparer.Ordinal)
                                     .ToList();
        Assert.Equal(expectedOrder, endpoints);
    }

    [Fact]
    public async Task EndpointWithPolicyIsProtectedAndHasPolicy()
    {
        await using var app = await BuildAppAsync();
        var report = EndpointAuthReport.From(app.Services);

        var adminUsers3 = report.Endpoints.Single(e => e.Route == "/admin/users3" && e.Method == "GET");
        Assert.Equal(AccessLevel.Protected, adminUsers3.Access);
        Assert.Contains("Admin", adminUsers3.Policies);
        Assert.Empty(adminUsers3.Roles);
        Assert.Empty(adminUsers3.Schemes);
    }

    [Fact]
    public async Task RolesAndSchemesAreReadFromAuthorizeData()
    {
        await using var app = await BuildAppAsync();
        var report = EndpointAuthReport.From(app.Services);

        var withRoles = report.Endpoints.Single(e => e.Route == "/withroles" && e.Method == "GET");
        Assert.Equal(AccessLevel.Protected, withRoles.Access);
        Assert.Equal(ExpectedRoles, withRoles.Roles);
        Assert.Equal(ExpectedSchemes, withRoles.Schemes);
    }

    // Acceptance: an endpoint with [Authorize] and [AllowAnonymous] gives Anonymous and EAR002,
    // because the [AllowAnonymous] metadata wins.
    [Fact(DisplayName = "an endpoint with [Authorize] and [AllowAnonymous] gives Anonymous and EAR002")]
    public async Task AllowAnonymousWithAuthorizeGivesAnonymousAndFindingEar002()
    {
        await using var app = await BuildAppAsync();
        var report = EndpointAuthReport.From(app.Services);

        var mixed = report.Endpoints.Single(e => e.Route == "/mixed" && e.Method == "GET");
        Assert.Equal(AccessLevel.Anonymous, mixed.Access);
        Assert.Contains(report.Findings, f => f.Code == "EAR002");
    }

    [Fact]
    public async Task OpenEndpointGivesEar001WithExactMessage()
    {
        await using var app = await BuildAppAsync();
        var report = EndpointAuthReport.From(app.Services);

        var open = report.Endpoints.Single(e => e.Route == "/admin/users" && e.Method == "GET");
        Assert.Equal(AccessLevel.Open, open.Access);
        var finding = report.Findings.Single(f => f.Code == "EAR001" && f.Message == "GET /admin/users has no authorization");
        Assert.NotNull(finding);
    }

    [Fact]
    public async Task UnregisteredPolicyGivesEar003()
    {
        await using var app = await BuildAppAsync();
        var report = EndpointAuthReport.From(app.Services);

        Assert.Contains(report.Findings, f => f.Code == "EAR003" && f.Message.Contains("Ghost", StringComparison.Ordinal));
    }

    [Fact]
    public async Task UnregisteredPolicyWithoutAuthorizationServicesGivesEar003()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        await using var app = builder.Build();
        app.MapGet("/ghost", () => "x").RequireAuthorization("Ghost");
        await app.StartAsync();

        var report = EndpointAuthReport.From(app.Services);

        Assert.Contains(report.Findings, f => f.Code == "EAR003" && f.Message.Contains("Ghost", StringComparison.Ordinal));
    }

    [Fact]
    public async Task CustomPolicyProviderIsUsedToCheckPolicyRegistration()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<IAuthorizationPolicyProvider, DynamicPolicyProvider>();
        builder.Services.AddAuthorization();
        await using var app = builder.Build();
        app.MapGet("/dynamic", () => "x").RequireAuthorization("Dynamic");
        await app.StartAsync();

        var report = EndpointAuthReport.From(app.Services);

        var dynamicEndpoint = report.Endpoints.Single(e => e.Route == "/dynamic" && e.Method == "GET");
        Assert.Equal(AccessLevel.Protected, dynamicEndpoint.Access);
        Assert.Contains("Dynamic", dynamicEndpoint.Policies);
        Assert.DoesNotContain(report.Findings, f => f.Code == "EAR003" && f.Message.Contains("Dynamic", StringComparison.Ordinal));
    }

    [Fact]
    public async Task MapGroupRequireAuthorizationGivesProtectedWithPolicy()
    {
        await using var app = await BuildAppAsync();
        var report = EndpointAuthReport.From(app.Services);

        var sub = report.Endpoints.Single(e => e.Route == "/admin/sub" && e.Method == "GET");
        Assert.Equal(AccessLevel.Protected, sub.Access);
        Assert.Contains("Admin", sub.Policies);
    }

    [Fact]
    public async Task ControllersWithAuthorizeAttributesAreCovered()
    {
        await using var app = await BuildAppAsync();
        var report = EndpointAuthReport.From(app.Services);

        var admin = report.Endpoints.Single(e => e.Route == "api/TestController/admin" && e.Method == "GET");
        Assert.Equal(AccessLevel.Protected, admin.Access);
        Assert.Contains("Admin", admin.Policies);

        var authorized = report.Endpoints.Single(e => e.Route == "api/TestController/protected" && e.Method == "GET");
        Assert.Equal(AccessLevel.Protected, authorized.Access);

        var open = report.Endpoints.Single(e => e.Route == "api/TestController/open" && e.Method == "GET");
        Assert.Equal(AccessLevel.Open, open.Access);
        Assert.Contains(report.Findings, f => f.Code == "EAR001" && f.Message == "GET api/TestController/open has no authorization");
    }

    [Fact]
    public async Task EndpointWithoutHttpMethodsIsReportedAsOpen()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddAuthorization();
        await using var app = builder.Build();
        app.MapMethods("/all", Array.Empty<string>(), static context => context.Response.WriteAsync("x"));
        await app.StartAsync();

        var report = EndpointAuthReport.From(app.Services);

        var all = report.Endpoints.Single(e => e.Route == "/all" && e.Method == "*");
        Assert.Equal(AccessLevel.Open, all.Access);
        Assert.Contains(report.Findings, f => f.Code == "EAR001" && f.Message == "* /all has no authorization");
    }

    [Fact]
    public async Task FallbackPolicyAppliesWhenNoExplicitAuth()
    {
        await using var app = await BuildAppAsync(withFallback: true);
        var report = EndpointAuthReport.From(app.Services);

        var open = report.Endpoints.Single(e => e.Route == "/admin/users" && e.Method == "GET");
        Assert.Equal(AccessLevel.Fallback, open.Access);
    }

    [Fact]
    public async Task AssertNoGapsThrowsListingRemainingGapsOnePerLine()
    {
        await using var app = await BuildAppAsync();
        var report = EndpointAuthReport.From(app.Services);

        var exception = Assert.Throws<EndpointAuthException>(() => report.AssertNoGaps(AllowHealth));
        var lines = exception.Message.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.NotEmpty(lines);
        Assert.Contains(lines, l => l == "GET /admin/users has no authorization");
    }

    [Fact]
    public async Task AssertNoGapsDoesNotThrowWhenEveryOpenEndpointIsAllowed()
    {
        await using var app = await BuildSingleRouteAppAsync("/health", allowAnonymous: false);
        var report = EndpointAuthReport.From(app.Services);
        var health = report.Endpoints.Single(e => e.Route == "/health" && e.Method == "GET");
        Assert.Equal(AccessLevel.Open, health.Access);
        Assert.Contains(report.Findings, f => f.Code == "EAR001" && f.Message == "GET /health has no authorization");
        report.AssertNoGaps(AllowHealth);
    }

    [Fact]
    public async Task AssertNoGapsThrowsWhenOpenEndpointIsNotAllowed()
    {
        await using var app = await BuildSingleRouteAppAsync("/health", allowAnonymous: false);
        var report = EndpointAuthReport.From(app.Services);

        var exception = Assert.Throws<EndpointAuthException>(() => report.AssertNoGaps([]));
        Assert.Contains(exception.Findings, f => f.Code == "EAR001" && f.Message == "GET /health has no authorization");
    }

    [Fact]
    public async Task StaleAllowedGivesEar004InAssertNoGaps()
    {
        await using var app = await BuildAppAsync();
        var report = EndpointAuthReport.From(app.Services);

        var exception = Assert.Throws<EndpointAuthException>(() => report.AssertNoGaps(AllowNonexistent));
        Assert.Contains(exception.Findings, f => f.Code == "EAR004");
    }

    [Fact]
    public async Task MalformedAllowedGivesEar004InAssertNoGaps()
    {
        await using var app = await BuildAppAsync();
        var report = EndpointAuthReport.From(app.Services);

        var exception = Assert.Throws<EndpointAuthException>(() => report.AssertNoGaps(AllowHealthAndMalformed));
        Assert.Contains(exception.Findings, f => f.Code == "EAR004");
    }

    // Acceptance: JSON and Markdown have the same rows.
    [Fact(DisplayName = "JSON and Markdown have the same rows")]
    public async Task JsonAndMarkdownHaveSameRows()
    {
        await using var app = await BuildAppAsync();
        var report = EndpointAuthReport.From(app.Services);

        var json = report.ToJson();
        var endpointsFromJson = JsonSerializer.Deserialize<List<EndpointAccess>>(json, ReadOptions);
        Assert.NotNull(endpointsFromJson);
        Assert.Equal(report.Endpoints.Count, endpointsFromJson!.Count);
        Assert.Equal(
            report.Endpoints.Select(e => (e.Method, e.Route, e.Access)),
            endpointsFromJson.Select(e => (e.Method, e.Route, e.Access)));

        var markdown = report.ToMarkdown();
        var lines = markdown.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(report.Endpoints.Count + 2, lines.Length); // header + separator + rows

        var rows = lines.Skip(2).Select(l => l.TrimEnd('\r')).ToList();
        Assert.All(report.Endpoints, e => Assert.Contains(rows, r => r.StartsWith($"| {e.Method} | {e.Route} |", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task MarkdownEscapesPipeInRoute()
    {
        await using var app = await BuildSingleRouteAppAsync("/pipe|test");

        var report = EndpointAuthReport.From(app.Services);
        var markdown = report.ToMarkdown();

        Assert.Contains("/pipe\\|test", markdown);
    }

    // Acceptance: the report never calls an endpoint.
    [Fact(DisplayName = "the report never calls an endpoint")]
    public async Task ReportNeverCallsEndpoint()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddAuthorization();
        await using var app = builder.Build();
        int callCount = 0;
        app.MapGet("/counter", () => { callCount++; return "ok"; });
        await app.StartAsync();

        var report = EndpointAuthReport.From(app.Services);

        Assert.NotNull(report);
        Assert.Equal(0, callCount);
    }

    private sealed class DynamicPolicyProvider : IAuthorizationPolicyProvider
    {
        private readonly DefaultAuthorizationPolicyProvider _fallback = new(Options.Create(new AuthorizationOptions()));

        public Task<AuthorizationPolicy> GetDefaultPolicyAsync() => _fallback.GetDefaultPolicyAsync();

        public Task<AuthorizationPolicy?> GetFallbackPolicyAsync() => _fallback.GetFallbackPolicyAsync();

        public Task<AuthorizationPolicy?> GetPolicyAsync(string policyName)
        {
            if (string.Equals(policyName, "Dynamic", StringComparison.Ordinal))
            {
                return Task.FromResult<AuthorizationPolicy?>(
                    new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
            }
            return _fallback.GetPolicyAsync(policyName);
        }
    }
}

[Route("api/TestController")]
[ApiController]
public sealed class TestController : ControllerBase
{
    [HttpGet("open")]
    public IActionResult Open() => Ok();

    [HttpGet("protected")]
    [Authorize]
    public IActionResult Protected() => Ok();

    [HttpGet("admin")]
    [Authorize(Policy = "Admin")]
    public IActionResult Admin() => Ok();
}

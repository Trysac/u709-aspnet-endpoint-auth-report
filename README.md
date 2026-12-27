# Trysac.AspnetEndpointAuthReport

Trysac.AspnetEndpointAuthReport reads the ASP.NET Core endpoint table from a running application's `IServiceProvider`, classifies each route endpoint by its authorization metadata, and reports endpoints that are open by mistake. The public namespace is `Trysac.AspnetEndpointAuthReport`.

## Installation (from repository)

The package is not published yet. Add a project reference to `src/Library.csproj`:

```bash
dotnet add reference ../path/to/aspnet-endpoint-auth-report/src/Library.csproj
```

## Usage

```csharp
using Trysac.AspnetEndpointAuthReport;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthorization();
var app = builder.Build();
app.MapGet("/health", () => "ok").AllowAnonymous();
app.MapGet("/admin/users", () => "users");

var report = EndpointAuthReport.From(app.Services);
report.AssertNoGaps(allow: ["GET /health"]); // throws EndpointAuthException
```

`EndpointAuthReport.From(app.Services)` is synchronous. It reads endpoint metadata and never invokes endpoint handlers.

Public API:

- `EndpointAuthReport.From(IServiceProvider services)` creates a report from the `EndpointDataSource` services registered in `services`. A null `services` throws `ArgumentNullException`.
- `report.Endpoints` lists one `EndpointAccess` per route endpoint, ordered by route and then by HTTP method. `EndpointAccess` carries `Method`, `Route`, `Access`, `Policies`, `Roles` and `Schemes`. `Access` is an `AccessLevel`.
- `AccessLevel` is `Anonymous` when `IAllowAnonymous` metadata is present, `Protected` when authorization metadata or a policy is present, `Fallback` when no explicit authorization metadata exists but `AuthorizationOptions.FallbackPolicy` applies, and `Open` when nothing applies.
- `report.Findings` lists `AuthFinding` records with `Code` and `Message`. Codes: `EAR001` for an open endpoint (`<METHOD> <route> has no authorization`), `EAR002` when an endpoint has both `AllowAnonymous` and authorization metadata (anonymous wins), `EAR003` for a policy name that is not registered, and `EAR004` for an `AssertNoGaps` allowed entry that matches no endpoint.
- `report.AssertNoGaps(IEnumerable<string> allow)` throws `EndpointAuthException` when open endpoints remain outside `allow` or when an allowed entry matches no endpoint. The exception's `Findings` property contains the `AuthFinding` records; the message lists the remaining gaps, one per line. Entries are matched in the form `<METHOD> <route>`, for example `GET /health`.
- `report.ToJson()` serializes the endpoint rows to JSON. `report.ToMarkdown()` returns a Markdown table. Both use the same ordered endpoint rows; `ToMarkdown()` escapes the pipe character in routes.

Limits: the report inspects endpoint metadata only. It does not execute policies with real users, does not replace runtime authorization, does not scan source code or configuration, and does not cover gRPC endpoints. It reports the policy names and schemes declared in metadata and checks policy registration through `IAuthorizationPolicyProvider`.

See [docs/SECURITY.md](docs/SECURITY.md) for the threat model.

## Project setup

The library project declares no `FrameworkReference`. It references the package `Microsoft.AspNetCore.OpenApi` so the ASP.NET Core shared framework is available to the build; the library itself does not use OpenAPI features. Resolved dependency versions are pinned in `packages.lock.json`, so restore with `dotnet restore Library.sln --locked-mode`.

## How to verify

Run the tests and the repository gates from the repository root:

```bash
dotnet restore Library.sln --locked-mode
dotnet test Library.sln
dotnet run --project scripts/Check --
```

The test suite is in `tests/EndpointAuthReportTests.cs` and runs a real endpoint pipeline with `Microsoft.AspNetCore.TestHost`. It covers endpoint ordering and fields, access classification, findings `EAR001`–`EAR004`, minimal API groups and controllers, `AssertNoGaps`, JSON/Markdown row equivalence with pipe escaping, and that the report never calls an endpoint handler.

## License

MIT

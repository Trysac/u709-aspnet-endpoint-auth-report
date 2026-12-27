# Testing

## Running

```sh
dotnet restore Library.sln --locked-mode
dotnet test Library.sln
dotnet run --project scripts/Check --
```

## Policy

Tests exercise the public API and assert observable results: endpoint rows, `Access`, findings, JSON/Markdown output and thrown `EndpointAuthException` failures. Tests are deterministic and use no network or remote service. They run a real endpoint pipeline with `Microsoft.AspNetCore.TestHost`.

## Tiers

The repository has one test suite in `tests/EndpointAuthReportTests.cs`; `dotnet test Library.sln` runs it. The tests use the real ASP.NET Core routing and authorization metadata pipeline through `TestHost`, with no external tools or downloads.

## Layout

- `tests/EndpointAuthReportTests.cs` — xUnit tests in namespace `Trysac.AspnetEndpointAuthReport.Tests`. It covers endpoint enumeration and ordering, `AccessLevel` classification, findings `EAR001`–`EAR004`, minimal API groups and controllers, `AssertNoGaps`, JSON/Markdown row equivalence (`JSON and Markdown have the same rows`), pipe escaping in Markdown routes, and that the report never calls an endpoint handler (`the report never calls an endpoint`).
- `tests/Library.Tests.csproj` — test project referencing the library, xUnit and `Microsoft.AspNetCore.TestHost`.

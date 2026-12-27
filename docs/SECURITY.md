# Security notes

## Threat model

`Trysac.AspnetEndpointAuthReport` is a metadata-reading library with no file, network or shell I/O. It takes an `IServiceProvider`, enumerates `EndpointDataSource` endpoints registered in the running application, and reads authorization metadata. It does not invoke endpoint handlers, authenticate callers or enforce policies.

Defended:

- **Null input**: `EndpointAuthReport.From` validates the service provider and throws `ArgumentNullException` for null.
- **No handler execution**: the report reads `RouteEndpoint` metadata and never calls an endpoint delegate; the test `the report never calls an endpoint` asserts this.
- **No I/O, no secrets**: the library does not read files, open sockets, start processes or store credentials.
- **No unsafe deserialization**: the library does not use `BinaryFormatter` or deserialize untrusted bytes.
- **Reproducible dependency resolution**: NuGet dependencies are pinned in `packages.lock.json` and restored with `dotnet restore Library.sln --locked-mode`; the SDK version is pinned in `global.json`.

Not defended:

- **Runtime authorization**: the library reports metadata; it does not decide whether a request is authorized.
- **Policy correctness**: it checks whether a policy name is registered, but does not test policies with real users or claims.
- **Source or configuration drift**: it observes the endpoint table of the `IServiceProvider` passed to `From`; it does not scan source code, attributes or configuration files.
- **gRPC and non-route endpoints**: only `RouteEndpoint` metadata from the endpoint data sources is reported.
- **Host and dependency vulnerabilities**: the library is not a security boundary and does not replace patching, host hardening or runtime authorization.
- **Admin UI**: there is no admin page.

## Publishing

No package is published yet. Publishing to nuget.org would require an account and an API key, which are never stored in the repository. Releases are git tags.

To report a vulnerability, use the repository issue tracker at https://github.com/Trysac/u709-aspnet-endpoint-auth-report.

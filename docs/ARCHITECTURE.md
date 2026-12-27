# Architecture

`EndpointAuthReport.From(IServiceProvider)` obtains every `EndpointDataSource` service from the application's `IServiceProvider` and enumerates its endpoints. For each route endpoint it extracts the HTTP methods and route pattern, then classifies access from metadata:

- `IAllowAnonymous` metadata makes the endpoint `Anonymous`.
- `IAuthorizeData` metadata (from attributes, `RequireAuthorization`, groups or controllers) makes it `Protected`, with policies, roles and authentication schemes collected from all authorize attributes.
- With no explicit authorization metadata, `AuthorizationOptions.FallbackPolicy` makes the endpoint `Fallback`; with no fallback it is `Open`.

Findings use stable codes: `EAR001` (open endpoint), `EAR002` (endpoint has both `AllowAnonymous` and authorization metadata; anonymous wins), `EAR003` (policy name not registered) and `EAR004` (allowed entry in `AssertNoGaps` matches no endpoint).

`EndpointAuthReport.From` is synchronous and never invokes endpoint handlers; it only reads endpoint metadata. `ToJson()` and `ToMarkdown()` use the same ordered endpoint list, ordered by route and then HTTP method; pipe characters in routes are escaped in Markdown. `AssertNoGaps(IEnumerable<string> allow)` throws `EndpointAuthException` with the remaining findings when open endpoints are not allowed or an allowed entry matches no endpoint.

## Design decisions

- Use the existing `EndpointDataSource` and `IAuthorizeData`/`IAllowAnonymous` metadata rather than reflecting over attributes.
- Treat the fallback policy separately from explicit protection to distinguish `Fallback` from `Protected`.
- Keep `AssertNoGaps` strict: every allowed entry must match an actual endpoint, preventing stale lists.
- Check policy registration through `IAuthorizationPolicyProvider` so an unregistered policy name produces `EAR003`.

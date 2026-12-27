# Project record

## Objective

Lists every ASP.NET Core endpoint with its authorization policy and reports the ones left open by mistake, as text, JSON or a test. The library reads the running application's endpoint table and fails a test when an open endpoint is not on the allowed list.

## Scope

- Enumerate route endpoints from the application's `IServiceProvider` and expose `Method`, `Route`, `Access`, `Policies`, `Roles` and `Schemes`, ordered by route and then method.
- Classify endpoints as `Anonymous`, `Protected`, `Fallback` or `Open` from `IAllowAnonymous`, `IAuthorizeData` and `AuthorizationOptions.FallbackPolicy`.
- Produce findings `EAR001`–`EAR004`, including unregistered policy names and stale `AssertNoGaps` allowed entries.
- Cover minimal API groups and controllers with authorization attributes.
- Serialize endpoint rows to JSON and Markdown with the same ordered rows, escaping the pipe character in Markdown routes.
- Provide `AssertNoGaps` for test use and never invoke endpoint handlers.

## Out of scope

- Testing authorization policies with real users.
- An admin page.
- gRPC endpoints.
- Runtime request authorization; the library reports metadata and does not enforce access.

## Timeline

| Date | Event                                                 |
| ---- | ----------------------------------------------------- |
| 2026 | Repository created from the factory utility template. |

## Effort metrics

Measured values only; a value that has not been measured stays "pending measurement".

| Metric                  | Value               |
| ----------------------- | ------------------- |
| Tokens (input / output) | 4323462 / 223982    |
| Hours (human)           | pending measurement |
| Cost (USD)              | 0.3130              |

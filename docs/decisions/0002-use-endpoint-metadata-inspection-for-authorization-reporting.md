# Use endpoint metadata inspection for authorization reporting

Status: accepted (generated, pending human review)

## Context

The library must determine authorization status of every endpoint without executing it or requiring network access.

## Decision

Read endpoint metadata from EndpointDataSource and classify based on IAllowAnonymous, IAuthorizeData, and AuthorizationOptions.FallbackPolicy.

## Consequences

Accurate classification without side effects; supports minimal APIs, controllers, and groups; findings are derived from metadata only.

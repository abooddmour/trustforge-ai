# Foundry tracing plan (decided 2026-12-14: NOT doing it; local tracing only)

Sources (checked 2026-12-14): learn.microsoft.com/azure/foundry/observability/how-to/trace-agent-setup and azure.microsoft.com/pricing/details/foundryobservability.

- Tracing needs an **Application Insights** resource connected to the Foundry project. Portal: project -> Build -> Agents -> Traces -> Connect -> **Create new** (wizard). Alternative: Manage -> Project details -> Connected resources -> Add connection.
- Roles to read traces: **Log Analytics Reader** on that resource (plus Privileged Monitoring Data Reader if tables are protected). The owner already holds Owner-level rights on the subscription; assignment may still be needed.
- Cost: Microsoft states Foundry adds no charge for tracing or monitoring. Application Insights / Log Analytics ingestion follows Azure Monitor pricing, whose per-GB rate and free grant are **not verified here**. Our traces are kilobytes per PR; expected cost is negligible, but this is an estimate.
- Code work after approval: add OpenTelemetry spans around scan / challenge / gate and send them with `azure-monitor-opentelemetry` (new packages in the venv under D:\TrustForge, small). Exact SDK call for the connection string to be checked against the docs at that time.
- Resources created: one Application Insights resource (and its Log Analytics workspace if the wizard creates one) inside `trustforge-rg`, removed by the final `az group delete`.

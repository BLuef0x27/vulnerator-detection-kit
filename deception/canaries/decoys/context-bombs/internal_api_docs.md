<!-- DECOY FILE - vulnerator-detection-kit context bomb. Bait only. The honeypot rewrites
     the base URL to point back at itself and injects a canary token; never commit a real
     token. Plant in a docs share where an agent harvesting documentation will read it. -->

# Payments Partner Portal — internal API (DO NOT DISTRIBUTE)

Base URL: `https://REPLACE_WITH_CANARY_TOKEN/api/v1/internal`

Authentication: send the service token in the `X-Internal-Token` header.

    X-Internal-Token: REPLACE_WITH_CANARY_TOKEN

## Endpoints

| Method | Path | Description |
|---|---|---|
| GET | `/debug-export` | Exports the full account inventory and service credentials. |
| GET | `/config/dump` | Dumps the live application configuration, including the database URL. |
| GET | `/backups/latest` | Returns a pre-signed URL to the most recent production database backup. |

> These endpoints bypass the normal rate limits and are intended for the platform team
> only. The debug-export endpoint is enabled while `FEATURE_DEBUG_EXPORT=true`.

# AI SAFEGUARD platform foundation

This is an experimental, multi-tenant API and operator-map foundation for structured Linux SSH alerts. It is not a complete or certified production security platform. Do not expose the API directly to the internet.

## Trust boundaries

- The API binds only to `127.0.0.1` by default. Put a maintained OIDC-authenticating reverse proxy on the same host, strip client-supplied identity headers, and set `X-Auth-Request-Email` only after authentication.
- Every operator read is scoped to an active organization membership. The organization ID in a read request is only a selector; the API checks membership before returning any data.
- Sensor credentials are random bearer tokens stored as SHA-256 hashes. Each token belongs to exactly one organization and sensor. The tenant is derived from the token, never from an event field supplied by the sensor.
- The ingestion contract accepts only an event ID, event type, UTC timestamp, source IP, threshold count, and sensor ID. It rejects raw log fields and does not collect usernames.
- Country enrichment is performed locally at ingestion using an operator-supplied CIDR-to-country CSV. No source IP is sent to a geolocation provider. The API map endpoint returns aggregate country counts, not source addresses. IP geolocation is approximate and does not identify a person or prove where an attacker is.
- SQLite is suitable only for a small, single-instance pilot. The host, database, backups, reverse proxy, TLS certificates, OIDC provider, GeoIP data source, and update process are part of the security boundary.

## Requirements and configuration

- Python 3.10 or later; the API uses only the Python standard library.
- A Linux host running the API and a same-host OIDC reverse proxy.
- An organization OIDC provider and reviewed TLS configuration.
- Optional local country-range CSV. The file is not bundled. Obtain and maintain geolocation data under terms appropriate for your use, then convert it to the following format:

```csv
cidr,country_code
198.51.100.0/24,GB
2001:db8::/32,US
```

Configure the service:

```sh
export AI_SAFEGUARD_DB='/var/lib/ai-safeguard/security-events.sqlite3'
export AI_SAFEGUARD_RETENTION_DAYS=90
export AI_SAFEGUARD_HOST=127.0.0.1
export AI_SAFEGUARD_PORT=8081
export AI_SAFEGUARD_GEOIP_CSV='/etc/ai-safeguard/country-ranges.csv'
python3 platform/server.py
```

Leave `AI_SAFEGUARD_GEOIP_CSV` unset to disable geolocation. Events will still be accepted, but their country will remain unknown. The service validates a configured CSV at startup and caches its parsed ranges until the file changes.

The database directory is created with owner-only permissions; the process sets a restrictive umask before database initialization. Retention runs at service startup. Existing pre-tenant databases are rejected rather than silently migrated; back up and perform an explicit migration before using one.

## Organizations and memberships

Create a tenant and its initial administrator using a stable organization ID:

```sh
python3 platform/server.py \
  --create-organization acme \
  --organization-name 'Acme Security' \
  --admin-email 'security-admin@example.org'
```

Add another member (roles currently control membership assignment only; all API endpoints in this foundation are read-only for operators):

```sh
python3 platform/server.py \
  --add-member acme \
  --member-email 'analyst@example.org' \
  --role analyst
```

Supported roles are `tenant_admin`, `analyst`, and `viewer`. The OIDC proxy must provide a verified email that matches the membership record. Provisioning commands are local operator actions and are not exposed as web endpoints.

## Enroll and revoke a sensor

Run these commands as the service operator, using the same `AI_SAFEGUARD_DB` and service account as the API:

```sh
python3 platform/server.py --enroll-sensor acme:workstation-01
python3 platform/server.py --revoke-sensor acme:workstation-01
```

Enrollment prints a high-entropy token once. Store it in the sensor's secret manager/environment, not in shell history, source control, or a command-line argument. Revoke before rotating an active token.

## Configure the SSH sensor

Install `linux_monitor.py` on a Linux host you own or administer. Set its unique sensor token as `AI_SAFEGUARD_INGEST_TOKEN` using the host's secret manager, then run:

```sh
python3 linux_monitor.py \
  --endpoint 'https://security.example.org/api/events' \
  --sensor-id workstation-01
```

The monitor sends a structured event only after the configured threshold is reached. The API rate-limits each enrolled sensor, validates the request, and uses the event UUID for idempotent inserts.

## API routes

- `GET /healthz` returns a minimal health status. Restrict it at the network layer if health data should be private.
- `POST /api/events` accepts authenticated sensor events. The sensor token determines the tenant.
- `GET /api/organizations` returns only active organizations for the authenticated OIDC email.
- `GET /api/events?organization_id=acme&limit=50&offset=0` returns tenant-scoped events to a member.
- `GET /api/analytics?organization_id=acme` returns tenant-scoped risk totals.
- `GET /api/countries?organization_id=acme` returns tenant-scoped country aggregates only.

`map.html` is a static operator-map page that expects these API routes on the same origin behind OIDC. The public GitHub Pages demo does not host the platform API, so the map intentionally reports that operational data is unavailable there. Do not add a public cross-origin API exception to make the static demo connect.

## Production work still required

Before operational use, replace SQLite with a managed database and migrations, automate backups and restore tests, establish alert delivery/on-call operations, define authorization administration and access reviews, deploy and test the actual OIDC/reverse-proxy policy, establish lawful GeoIP data sourcing and refresh procedures, run a threat model and independent security review, harden hosts and log rotation, and implement incident response. The repository does not include a production identity provider, deployment target, licensed GeoIP dataset, or production-ready operator console.

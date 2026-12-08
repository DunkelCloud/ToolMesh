# Coverage report

Source: Cloudflare API 4.0.0 (openapi.json of github.com/cloudflare/api-schemas at commit 431b573bf5794196b6f6fa56bcb9f87453f47544)

SHA-256: e9b8545bed915412b6c3dc340681ef72cbafab64d5b53b1e55514c639615b13f

## Operations

| | Operations |
| --- | ---: |
| In the document | 3997 |
| Dropped by filters | 1221 |
| &nbsp;&nbsp;deprecated | 330 |
| &nbsp;&nbsp;path: /{account_or_zone}/\* | 138 |
| &nbsp;&nbsp;x-fern-availability: alpha | 8 |
| &nbsp;&nbsp;x-fern-availability: beta | 521 |
| &nbsp;&nbsp;x-fern-availability: deprecated | 130 |
| &nbsp;&nbsp;x-forge-hidden: true | 24 |
| &nbsp;&nbsp;x-stability: beta | 70 |
| Not expressible as a tool | 103 |
| Outside the scope | 2475 |
| **Generated tools** | **198** |

Without the scope, 2673 tools would be generated. Names wanted by more than one operation of the document: 39.
Inside the scope, 4 operations could not be expressed as a tool.

## Generated tools

| SDK group | Tools |
| --- | ---: |
| (no SDK group) | 8 |
| accounts | 2 |
| dns | 48 |
| email-auth | 3 |
| email-routing | 19 |
| email-sending | 20 |
| workers | 42 |
| zones | 56 |

| Name source | Tools |
| --- | ---: |
| path | 8 |
| sdk | 190 |

| Access (from the HTTP method) | Tools |
| --- | ---: |
| dangerous | 27 |
| read | 85 |
| write | 86 |

| Pagination | Tools |
| --- | ---: |
| cursor | 2 |
| inherit | 11 |
| none | 185 |

| Success response | Tools |
| --- | ---: |
| envelope | 189 |
| json-without-envelope | 7 |
| no-content | 1 |
| text | 1 |

Longest name: `get_complaints_email_sending_subdomains_reputation` (50 characters).

| Extension | Tools with it | Tools without it |
| --- | ---: | ---: |
| x-fern-availability | 198 | 0 |
| x-forge-hidden | 0 | 198 |
| x-forge-require-confirmation | 14 | 184 |
| x-stability | 0 | 198 |
| x-stainless-skip | 0 | 198 |

Read-only body properties left out (the API reports them, a caller does not set them): 54.

## Name collisions

- disable_email_routing
  - DELETE /zones/{zone_id}/email/routing/dns → disable_email_routing
  - POST /zones/{zone_id}/email/routing/disable → create_zone_email_routing_disable (filtered)
- enable_email_routing
  - POST /zones/{zone_id}/email/routing/dns → enable_email_routing
  - POST /zones/{zone_id}/email/routing/enable → create_zone_email_routing_enable (filtered)
- list_account_email_routing_rules
  - GET /accounts/{account_id}/email/routing/rules → list_account_email_routing_rules
  - GET /{account_or_zone}/{account_or_zone_id}/email/routing/rules → list_email_routing_rules (filtered)

## Operations in scope that are not expressible

- GET /accounts/{account_id}/email/sending/messages/{message_id}: response 200 is not JSON or text (message/rfc822)
- POST /accounts/{account_id}/workers/assets/upload: request body only as multipart/form-data
- POST /zones/{zone_id}/dns_records/import: request body only as multipart/form-data
- PUT /accounts/{account_id}/workers/scripts/{script_name}/schedules: request body is not a JSON object

## Request bodies flattened from oneOf/anyOf

- create_dns_records
- edit_dns_records
- edit_zones_settings
- send_email_sending
- update_dns_records
- update_email_sending_subdomains
- update_workers_secrets

## Parameters with more than one type (narrowed to the type in brackets; other forms cannot be sent)

- edit_zones_automatic_platform_optimization.value (string)
- edit_zones_settings.value (string)
- send_email_sending.bcc (string)
- send_email_sending.cc (string)
- send_email_sending.from (string)
- send_email_sending.reply_to (string)
- send_email_sending.to (string)
- update_zones_hostnames_settings_tls.value (string)

## Query arrays sent as one comma-separated string (explode: false)

- list_zones.type

## Parameters left out

None.

## Parameters named account (a backend with user_credentials reserves the name and refuses such a tool)

- create_zones (body)

## Path parameters added from the path template

None.

## Not expressible, all operations

| Reason | Tools |
| --- | ---: |
| request body is an object without declared properties | 9 |
| request body is not a JSON object | 49 |
| request body only as application/javascript, multipart/form-data, text/javascript | 1 |
| request body only as application/octet-stream | 3 |
| request body only as application/octet-stream, multipart/form-data | 1 |
| request body only as application/x-ndjson | 2 |
| request body only as multipart/form-data | 17 |
| request body only as text/plain | 2 |
| required body parameter | 3 |
| required header parameter | 1 |
| response 200 is not JSON or text | 15 |


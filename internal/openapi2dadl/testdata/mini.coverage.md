# Coverage report

Source: Mini API 1.2.3 (mini.json)

SHA-256: 0123abcd

## Operations

| | Operations |
| --- | ---: |
| In the document | 21 |
| Dropped by filters | 4 |
| &nbsp;&nbsp;deprecated | 1 |
| &nbsp;&nbsp;path: /{scope}/\* | 1 |
| &nbsp;&nbsp;x-availability: beta | 1 |
| &nbsp;&nbsp;x-hidden: true | 1 |
| Not expressible as a tool | 7 |
| Outside the scope | 1 |
| **Generated tools** | **9** |

Without the scope, 10 tools would be generated. Names wanted by more than one operation of the document: 1.
Inside the scope, 7 operations could not be expressed as a tool.

## Generated tools

| SDK group | Tools |
| --- | ---: |
| (no SDK group) | 1 |
| gadgets | 1 |
| widgets | 5 |
| zones | 2 |

| Name source | Tools |
| --- | ---: |
| path | 3 |
| sdk | 6 |

| Access (from the HTTP method) | Tools |
| --- | ---: |
| dangerous | 1 |
| read | 6 |
| write | 2 |

| Pagination | Tools |
| --- | ---: |
| cursor | 1 |
| inherit | 1 |
| none | 7 |

| Success response | Tools |
| --- | ---: |
| envelope | 6 |
| json-without-envelope | 1 |
| no-content | 1 |
| text | 1 |

Longest name: `list_account_widgets_script` (27 characters).

| Extension | Tools with it | Tools without it |
| --- | ---: | ---: |
| x-availability | 0 | 9 |
| x-hidden | 0 | 9 |

Read-only body properties left out (the API reports them, a caller does not set them): 1.

## Name collisions

- get_zones_settings
  - GET /zones/{zone_id}/settings/a → get_zone_settings_a
  - GET /zones/{zone_id}/settings/b → get_zone_settings_b

## Operations in scope that are not expressible

- GET /accounts/{account_id}/elsewhere: own server URL (https://upload.example.com)
- GET /accounts/{account_id}/events: response 200 is not JSON or text (text/event-stream)
- GET /accounts/{account_id}/odd/{odd-id}: path placeholder {odd-id} is not a word ToolMesh substitutes
- GET /accounts/{account_id}/widgets/{widget_id}/export: response 200 is not JSON or text (application/zip)
- POST /accounts/{account_id}/clash: required body parameter "label" has the same name as a query parameter
- PUT /accounts/{account_id}/gadgets: request body is not a JSON object
- PUT /accounts/{account_id}/widgets/{widget_id}/script: request body only as multipart/form-data

## Request bodies flattened from oneOf/anyOf

- edit_widgets

## Parameters with more than one type (narrowed to the type in brackets; other forms cannot be sent)

- create_widgets.anything (string)
- create_widgets.meta (string)
- edit_widgets.value (string)

## Query arrays sent as one comma-separated string (explode: false)

- create_widgets.ids

## Parameters left out

- create_widgets: Authorization (header the backend or the HTTP client sets)
- create_widgets: notes (body, same name as the query parameter)
- get_widgets: stale (path, not in the path template)
- list_widgets: session (cookie)

## Parameters named account (a backend with user_credentials reserves the name and refuses such a tool)

None.

## Path parameters added from the path template

- delete_widgets: account_id
- delete_widgets: widget_id
- edit_widgets: account_id
- edit_widgets: widget_id
- list_account_widgets_script: account_id
- list_account_widgets_script: widget_id
- list_gadgets: account_id

## Not expressible, all operations

| Reason | Tools |
| --- | ---: |
| own server URL | 1 |
| path placeholder {odd-id} is not a word ToolMesh substitutes | 1 |
| request body is not a JSON object | 1 |
| request body only as multipart/form-data | 1 |
| required body parameter | 1 |
| response 200 is not JSON or text | 2 |


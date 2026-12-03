---
status: accepted
date: 2026-12-03
---

# A Failed Tool Call Throws in execute_code

## Context and Problem Statement

ToolMesh runs code that calls tools in two JavaScript sandboxes: the
composites of a DADL (`api.<tool>()`) and `execute_code`
(`toolmesh.<tool>()`). The DADL spec says what a failed call looks like in
such code: it "rejects with an error" that carries a semantic code (§8.2).

Composites do that. `execute_code` never did. A failed call there resolved
to a value, and which value depended on where the call failed:

1. arguments that could not be coerced: `undefined`
2. a call that ended without a result (a transport error, a timeout): an
   object `{error, tool}`
3. an error result (an API's error status, a denied authorization, a
   rejected gate check, an MCP server's `isError`): the first text block of
   the result, parsed when it is JSON

A script could tell a failure from a result only by testing for these
shapes, and the third cannot be tested for: an error text that is JSON looks
like any result. The semantic code never reached the script. A script that
did not test went on with `undefined` fields: a failed edit returns no
revision, the script makes its next edit against a wrong one, and nobody
notices.

The reason for returning values was to let a loop go on after one failed
call. That reason was written down in a code comment only, and it was not
looked at again when composites got structured errors.

How does a failed tool call reach a script in `execute_code`?

## Decision Drivers

- One error contract for both sandboxes.
- The semantic codes of the DADL spec work where most model-written code
  runs.
- A script fails loudly. It does not go on with data it does not have.
- Models know `try`/`catch` and rejected promises from `fetch` and from
  SDKs. A test for the shape of a return value is unusual and gets left out.
- Operators with scripts and stored prompts written for the old behavior can
  move over at their own pace.
- The response of a run that ends early still lists the calls that were made.

## Considered Options

1. **Keep returning values**, and document the three shapes.
2. **Throw**, with no way back.
3. **Throw by default, with a setting of the server** that keeps the old
   behavior.
4. **A per-run choice** as an argument of `execute_code`, on top of 3.
5. **One return shape** `{ok, value, error}` for every call, without
   throwing.

## Decision Outcome

Chosen option: **3 with 4**.

**A failed call throws a `ToolError`.** In `execute_code` and in a composite
a failed call rejects with an `Error` whose `name` is `ToolError`:

| Property | Content |
| --- | --- |
| `message` | What failed, as text. Names the call. |
| `tool` | Canonical name of the tool, `<backend>_<tool>`. |
| `backend` | Name of the backend that owns the tool; empty for a built-in tool. |
| `trace_id` | ID of the call in the log and the audit trail; in a composite, of the composite's call. Empty when the failure came before a call was recorded. |
| `code` | Semantic code, see below. Never absent. |
| `http_status` | Status the API answered with. Only for an API's answer. |
| `provider_code` | The API's own error code. Only when the API gave one. |
| `api_message` | The API's message. Only when the API gave one. |
| `retryable` | `true` when the failure is temporary and the same call can be made again without doing anything twice. |
| `result` | The content of the error result, when the backend answered the failure with a JSON object or array, such as the exit code and the output of a command. Only then, and not enumerable. |

`code` is the semantic code of the DADL spec §8.2 for a failure an API
answered with (`not_found`, `conflict`, `rate_limited`, ..., or what
`errors.map` names). For every other failure it is one of:

| Code | Failure |
| --- | --- |
| `invalid_input` | The arguments do not match the tool's declaration. |
| `denied` | The caller is not authorized to call the tool. |
| `gate_rejected` | A gate policy rejected the call, or its response. |
| `timeout` | The call did not end in time. |
| `tool_error` | The call failed and no more is known: an MCP server's `isError`, a transport error. |

The first and the fourth are codes of the DADL spec, used for the same thing.
The other three stand next to the spec's codes and do not overlap with them.

`retryable` is `true` for a status the DADL lists under `retry_on` or
`not_ready_on`, after ToolMesh's own retries, and only for a call ToolMesh
would repeat itself. For a write without `idempotency` or `retry_unsafe` it
is `false`: the API may have carried the write out.

`result` is what the call resolves to with `on_error: "return"`, for the
failures whose fields a script reads. Without it a script would have to
parse `message` to learn the exit code of a command.

The error is a plain JavaScript object for which `e instanceof ToolError`
holds. Its fields are own, enumerable properties, so `JSON.stringify(e)` and
a script that returns the error show the failure; `result`, which can be
large, is left out of both. It does not give the script the Go error behind
it, no code of the script runs while it is built, and its texts leave the
gateway as an error text does: without the query of a URL, and bounded in
length. That holds in composites too, where the message of a failed call
was neither until now.

**The server chooses the default, a run can choose the other.**
`TOOLMESH_CODE_ON_ERROR` is `throw` (default) or `return`. The argument
`on_error` of `execute_code` sets the mode for one run. With `return` a
failed call resolves to the same three values as before. They stay exactly
as they were, so that a script written for them keeps working until it is
changed.

**The response lists a failed call with its structured error.** In both
modes the entry of a failed call carries `toolError`, an object with the
properties above except `result`, next to what such an entry has always
carried (the error text or the result, and the arguments). Nothing that was
in the response changes; the metadata of an error result gains the code and
the trace ID of a refusal, and `retryable`.

**The model is told.** `discover_tools` starts every listing with one line
that says how a failed call reaches a script on this server, and its
TypeScript declarations declare `ToolError`. The description of
`execute_code` says the same. A script that ends on a `ToolError` it did not
catch gets an error that says so and names `try`/`catch`.

**A failure cannot get lost.** A `ToolError` the script does not catch ends
the run. So does one that sits, when the script is done, in a promise whose
rejection nothing handles (`items.forEach(async ...)`, a promise that was
started and never awaited): there the script would reach its end without
the failure and without the data, which is the silent continuation this
decision removes. The run fails and names the cause. This is stricter than
a script may expect: one that starts several calls and awaits only the
first fails as well when another of them failed, because nothing ever
looked at that failure. A call handed to `Promise.all` or
`Promise.allSettled` is looked at: its rejection has a handler, and the
script gets the first failure through the promise it awaits.

**What ends a run still ends it.** A call refused for a missing hint proof,
the run's deadline and the limit of 50 calls stop the script in both modes,
and none of them can be caught. The limit could be caught before; with
`try`/`catch` around every call a script would have taken the calls beyond
the limit for failed ones. `toolmesh.discover()` and `toolmesh.describe()`
are not tool calls and keep throwing plain errors.

### Why not the others

- **1** leaves two contracts and the silent continuation. The spec's sentence
  about failed calls stays untrue for `execute_code`.
- **2** breaks running scripts with no way for an operator to test before the
  change, or to take time for stored prompts.
- **5** makes the shapes one, but a script still has to unwrap every result,
  and one that does not goes on as before. It also differs from composites.

### Consequences

- Good: `if (e.code === "not_found")` works in `execute_code`.
- Good: one contract, one description and one set of tests for both
  sandboxes.
- Good: a script that ignores failures stops at the first one. The caller
  sees which call failed, and what ran before it.
- Bad: a breaking change. A script that relied on a loop going on after a
  failed call now stops there. It needs `try`/`catch` per item, or the server
  runs with `TOOLMESH_CODE_ON_ERROR=return` until the scripts are changed.
- The text of a composite that fails on a child call it does not catch
  names `ToolError` where it named `GoError`. That text reaches callers of
  the composite in either mode.
- Bad: two modes to describe and to test for as long as `return` exists.
- The counter `toolmesh_codemode_swallowed_errors_total` counts with
  `return` only. Under `return` it tells an operator how many scripts still
  finish with a failed call behind them, which is the number to look at
  before switching to `throw`.

### Confirmation

`internal/mcp/sandbox_error_contract_test.go` drives the same failures
through both sandboxes and both modes, from the real pipeline: a REST
backend with an errors config, the authorization engine, a gate policy and
an MCP server. It fails when the sandboxes report a failure differently, and
when a value of the `return` mode changes.

### Not decided here

- When `return` is removed.
- One difference remains between the sandboxes and is not about the shape of
  errors: a composite's child call does not pass the post-execution gate,
  which runs once on the composite's result. A response the gate rejects in
  `execute_code` reaches the composite's code.
- Units: an `api.<backend>.<tool>()` call there returns the result object,
  error results included, and throws only when the call ends without a
  result.

## More Information

- [DADL spec §8.2](../dadl-spec-v0.2.md): semantic error codes
- [Configuration: Errors in execute_code](../configuration.md#errors-in-execute_code)

// Copyright 2026 Dunkel Cloud GmbH
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package backend

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/DunkelCloud/ToolMesh/internal/jsonsize"
)

// All callers of a backend share one session, and the SDK ends the session
// over an answer it cannot take: one that is larger than it reads, one that
// is no JSON-RPC message, one that refuses the request with an HTTP status
// alone. A caller can bring such an answer about, for example with an
// argument that is larger than the server takes. The transport of ToolMesh
// therefore sees every answer first (sessionTransport.takeAnswer) and puts a
// JSON-RPC error in the place of one the SDK would end the session over: the
// error fails the request it answers and nothing else.
//
// An answer that is too large is replaced whatever the request was. The
// other two are replaced for the calls of tools only, and nothing a server
// says to a call ends the session, not even that it does not know it. What
// it answers to the requests ToolMesh sends on its own, a ping or the
// reading of the tool list, is out of the callers' hands and decides about
// the session. A server that was restarted may say with any status that it
// does not know the session, and it has to be connected again then: ToolMesh
// asks it after a call was refused (see MCPAdapter.send). A refused ping
// decides nothing by itself, because a server may refuse pings and nothing
// else: whoever sent it does (see MCPAdapter.forgotten and refusesSession).

// callTrace is what the transport finds out about one attempt to call a
// tool. It travels in the context of the call, which the SDK gives every
// request it sends for the call.
type callTrace struct {
	// sent says that the call was handed to the connection. The backend may
	// have run it from then on.
	sent atomic.Bool
	// unknownSession says that the server answered the call with the 404 of
	// a server that does not know the session, and has not looked at the
	// call then.
	unknownSession atomic.Bool
	// refused is the HTTP status the backend refused the call with, 0 when
	// it did not.
	refused atomic.Int32
	// unusable says that the backend answered the call with something that
	// is no answer of an MCP server.
	unusable atomic.Bool
	// id is the ID of the call. It is set before the answer is read, and
	// not again.
	id json.RawMessage
	// resumed is the event after which the SDK last asked for the rest of
	// an answer whose stream had ended, and tries how often it did so in a
	// row for that event. Only the goroutine that reads the answer uses
	// them.
	resumed string
	tries   int
}

// badAnswer reports whether the backend refused the call with an HTTP status
// or answered it with something that is no answer of an MCP server.
func (t *callTrace) badAnswer() bool { return t.refused.Load() != 0 || t.unusable.Load() }

// countResume notes that the SDK asks for what follows event.
func (t *callTrace) countResume(event string) {
	if event != t.resumed {
		t.resumed, t.tries = event, 0
	}
	t.tries++
}

// refuse notes the HTTP status the call was refused with.
func (t *callTrace) refuse(status int) { t.refused.Store(int32(status)) } //nolint:gosec // three digits

// callTraceKey is the context key of a callTrace.
type callTraceKey struct{}

// traceOf returns the trace of the call a request is sent for, nil for a
// request that ToolMesh sends on its own.
func traceOf(ctx context.Context) *callTrace {
	trace, _ := ctx.Value(callTraceKey{}).(*callTrace)
	return trace
}

// notTaken reports whether a call that failed with err has not reached a
// tool, because its session was over. Only such a call may be sent again:
// another one may have run. What the error says does not count, since the
// backend can send any code and any text.
func (t *callTrace) notTaken(err error) bool { return !t.sent.Load() && sessionOver(err) }

// sessionOver reports whether a request failed because its session was over.
func sessionOver(err error) bool {
	return errors.Is(err, mcp.ErrConnectionClosed) || errors.Is(err, mcp.ErrSessionMissing) || errors.Is(err, io.EOF)
}

// refusedKey is the context key of the HTTP status that a request ToolMesh
// sends on its own is refused with.
type refusedKey struct{}

// noteRefusal returns a context for requests of ToolMesh's own. status gets
// the HTTP status of an answer to them that is no 2xx.
func noteRefusal(ctx context.Context, status *atomic.Int32) context.Context {
	return context.WithValue(ctx, refusedKey{}, status)
}

// boundedTransport is the transport of a backend that sends all of its
// answers over one connection. An answer the SDK would take too much memory
// to decode fails the request it is for.
type boundedTransport struct{ mcp.Transport }

// Connect implements mcp.Transport.
func (t *boundedTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &boundedConnection{Connection: conn}, nil
}

type boundedConnection struct{ mcp.Connection }

// Read implements mcp.Connection.
func (c *boundedConnection) Read(ctx context.Context) (jsonrpc.Message, error) {
	for {
		msg, err := c.Connection.Read(ctx)
		if err != nil {
			return msg, err
		}
		switch m := msg.(type) {
		case *jsonrpc.Response:
			if tooManyValues(m.Result) {
				return &jsonrpc.Response{ID: m.ID, Error: errAnswerTooManyValues}, nil
			}
		case *jsonrpc.Request:
			// A notification, or a request to ToolMesh, which has nothing
			// to offer that takes as many.
			if tooManyValues(m.Params) {
				continue
			}
		}
		return msg, nil
	}
}

// tracedTransport is the transport of a backend that is not reached over
// HTTP. It notes in the trace of a call that the call goes out.
type tracedTransport struct{ mcp.Transport }

// Connect implements mcp.Transport.
func (t *tracedTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &tracedConnection{Connection: conn}, nil
}

type tracedConnection struct{ mcp.Connection }

// Write implements mcp.Connection.
func (c *tracedConnection) Write(ctx context.Context, msg jsonrpc.Message) error {
	if trace := traceOf(ctx); trace != nil {
		trace.sent.Store(true)
	}
	return c.Connection.Write(ctx, msg)
}

// maxMCPAnswerBytes is the size of the largest message a backend may send:
// one JSON document, one event of a stream, or one line of a stdio backend.
const maxMCPAnswerBytes = mcp.DefaultMaxEventSize

// maxMCPAnswerValues is how many values the JSON of an answer may have. The
// SDK decodes what a server may shape freely, such as the schema of a tool
// or the structured content of a result, into Go values, and a small one,
// such as an empty list, takes many times the memory of its text.
const maxMCPAnswerValues = 1 << 20

// errAnswerTooManyValues is the error of a request whose answer has more.
var errAnswerTooManyValues = &jsonrpc.Error{
	Code:    jsonrpc.CodeInternalError,
	Message: fmt.Sprintf("the answer of the backend has more than %d JSON values", maxMCPAnswerValues),
}

// tooManyValues reports whether an answer has more than maxMCPAnswerValues.
func tooManyValues(doc []byte) bool {
	// Each value takes a byte at least.
	return len(doc) > maxMCPAnswerValues && jsonValues(doc) > maxMCPAnswerValues
}

// jsonValues counts the values of a JSON document (see jsonsize.Count).
func jsonValues(doc []byte) int {
	containers, separators := jsonsize.Count(doc)
	return containers + separators
}

// errAnswerTooLarge is the error of a request whose answer is larger.
var errAnswerTooLarge = &jsonrpc.Error{
	Code:    jsonrpc.CodeInternalError,
	Message: fmt.Sprintf("the answer of the backend is larger than %d MB", maxMCPAnswerBytes>>20),
}

// errAnswerUnusable is the error of a call whose answer is no answer of an
// MCP server.
var errAnswerUnusable = &jsonrpc.Error{
	Code:    jsonrpc.CodeInternalError,
	Message: "the backend answered the call with something that is no JSON-RPC message",
}

// errCallCutOff marks the error of a call whose request failed as one that
// concerns the call alone.
var errCallCutOff = &jsonrpc.Error{Code: sdkCodeRejected, Message: "the backend gave no answer to the request, and may have run the call"}

// errNoRest is the error of a call whose answer began and then could not be
// read to its end.
var errNoRest = &jsonrpc.Error{Code: sdkCodeRejected, Message: "the connection ended before the answer of the backend was complete, and the backend did not send the rest"}

// maxResumes is how often the SDK may ask for the rest of an answer without
// getting anything new. It gives up after as many failures itself, and ends
// the session then.
const maxResumes = 5

// lastEventHeader names the event after which a stream is to go on.
const lastEventHeader = "Last-Event-ID"

// refusal is the error of a call the backend refused with an HTTP status.
// The SDK takes an error with this code for one that concerns the request
// alone.
func refusal(status int) *jsonrpc.Error {
	return &jsonrpc.Error{
		Code:    sdkCodeRejected,
		Message: fmt.Sprintf("the backend answered the call with HTTP status %d %s", status, http.StatusText(status)),
	}
}

// contentTypeEvents is the media type of an event stream.
const contentTypeEvents = "text/event-stream"

// mcpSessionHeader names the session a request belongs to.
const mcpSessionHeader = "Mcp-Session-Id"

// takeAnswer looks at the answer to a request before the SDK does. It bounds
// what is read of it, and replaces an answer that would end the session as
// described at the top of this file. An error fails the request.
func (t *sessionTransport) takeAnswer(req *http.Request, resp *http.Response) error {
	var (
		first = firstRequest(req)
		trace = traceOf(req.Context())
		ok    = resp.StatusCode/100 == 2
	)
	if resp.StatusCode == http.StatusSwitchingProtocols {
		// The body of this answer is the connection, and has no end.
		emptyBody(resp)
	}
	if isRedirect(resp) {
		return nil
	}
	if status, own := req.Context().Value(refusedKey{}).(*atomic.Int32); own && !ok {
		status.Store(int32(resp.StatusCode)) //nolint:gosec // three digits
	}
	id, method, answer := messageOf(first)
	switch {
	case isResume(first):
		takeRest(resp, trace)
		return nil
	case isNotificationStream(first):
		switch {
		case ok && t.eventsOnly:
			// The SDK bounds the events, and boundedConnection their values.
		case ok && mediaTypeOf(resp) == contentTypeEvents:
			resp.Body = newEventBody(resp.Body, nil, nil)
		case ok && id != nil:
			resp.Body = &documentBody{ReadCloser: resp.Body, id: id}
		case ok:
			resp.Body = limitBody(resp.Body)
		default:
			// Nobody needs what the server says to it, and it may leave the
			// body open: the connect would wait for its end.
			emptyBody(resp)
		}
		return nil
	}

	unawaited := isUnawaited(trace, id, method, answer)
	if trace != nil || unawaited {
		// The SDK ends the session when an answer names another one.
		resp.Header.Del(mcpSessionHeader)
	}
	if !ok && unawaited {
		emptyBody(resp)
		resp.StatusCode, resp.Status = http.StatusAccepted, "202 Accepted"
		return nil
	}
	if t.eventsOnly {
		// The answers of this transport come over its one stream, and the
		// SDK reads no other.
		if !ok && trace != nil {
			emptyBody(resp)
			trace.refuse(resp.StatusCode)
			return refusal(resp.StatusCode)
		}
		resp.Body = limitBody(resp.Body)
		return nil
	}
	if trace != nil && id != nil {
		trace.id = id
	}
	switch {
	case !ok:
		takeRefusal(first, resp, trace, id, method)
		return nil
	case id == nil:
		resp.Body = limitBody(resp.Body)
		return nil
	}
	switch mediaTypeOf(resp) {
	case contentTypeEvents:
		resp.Body = newEventBody(resp.Body, trace, id)
	case contentTypeJSON:
		return takeDocument(resp, trace, id)
	default:
		if trace != nil {
			emptyBody(resp)
			trace.unusable.Store(true)
			answerWith(resp, id, errAnswerUnusable)
			return nil
		}
		resp.Body = limitBody(resp.Body)
	}
	return nil
}

// isUnawaited reports whether a message, as messageOf describes it, is one
// that nobody waits for the outcome of: what ToolMesh answered to a request of
// the server, or the notice that it has given up a request. trace is that of
// the call the message is sent for.
func isUnawaited(trace *callTrace, id json.RawMessage, method string, answer bool) bool {
	return answer || id == nil && (trace != nil || method == mcpMethodCancelled)
}

// documentBody is a JSON document that is looked at when it is read, not
// before: whoever waits for the header does not wait for its end. One with too
// many values becomes an error for the request with the given ID.
type documentBody struct {
	io.ReadCloser
	id  json.RawMessage
	doc io.Reader // nil before the first Read
}

// Read implements io.Reader.
func (b *documentBody) Read(p []byte) (int, error) {
	if b.doc == nil {
		doc, err := io.ReadAll(limitBody(b.ReadCloser))
		if err != nil {
			return 0, err
		}
		if tooManyValues(doc) {
			doc = errorDocument(b.id, errAnswerTooManyValues)
		}
		b.doc = bytes.NewReader(doc)
	}
	return b.doc.Read(p)
}

// takeDocument is takeAnswer for a JSON document.
func takeDocument(resp *http.Response, trace *callTrace, id json.RawMessage) error {
	body, err := readBody(resp)
	switch {
	case err != nil:
		return fmt.Errorf("read the answer: %w", err)
	case len(body) > maxMCPAnswerBytes:
		answerWith(resp, id, errAnswerTooLarge)
	case tooManyValues(body):
		answerWith(resp, id, errAnswerTooManyValues)
	case trace != nil && !isMessage(body):
		trace.unusable.Store(true)
		answerWith(resp, id, errAnswerUnusable)
	default:
		resp.Body = io.NopCloser(bytes.NewReader(body))
	}
	return nil
}

// takeRefusal is takeAnswer for an answer with another status than a 2xx to
// the request first.
func takeRefusal(first *http.Request, resp *http.Response, trace *callTrace, id json.RawMessage, method string) {
	// The status that says that the server does not know the session. What
	// comes with it, such as a JSON-RPC error, changes nothing about that,
	// but the SDK would take it for an answer to the request.
	unknownSession := resp.StatusCode == http.StatusNotFound && first.Header.Get(mcpSessionHeader) != ""
	ping := trace == nil && method == mcpMethodPing
	if trace == nil && unknownSession && !ping {
		emptyBody(resp)
		return
	}
	body, _ := readBody(resp)
	body = body[:min(len(body), maxMCPAnswerBytes)]
	if trace == nil && !ping {
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return
	}
	if trace != nil {
		trace.unknownSession.Store(unknownSession)
		trace.refuse(resp.StatusCode)
	}
	answerWith(resp, id, cmp.Or(errorIn(body), refusal(resp.StatusCode)))
}

// takeRest is takeAnswer for the rest of an answer to a call, which the SDK
// asks for when the stream of the answer has ended before the answer came.
func takeRest(resp *http.Response, trace *callTrace) {
	switch {
	case resp.StatusCode/100 != 2:
		trace.refuse(resp.StatusCode)
		emptyBody(resp)
		endStream(resp, trace.id, refusal(resp.StatusCode))
	case mediaTypeOf(resp) != contentTypeEvents:
		trace.unusable.Store(true)
		emptyBody(resp)
		endStream(resp, trace.id, errAnswerUnusable)
	default:
		resp.Body = newEventBody(resp.Body, trace, trace.id)
	}
}

// isResume reports whether the SDK asks with req for the rest of an answer
// to a call.
func isResume(req *http.Request) bool {
	trace := traceOf(req.Context())
	return trace != nil && trace.id != nil && req.Method == http.MethodGet
}

// noRest is the answer to a request for the rest of an answer that did not
// come: it fails the call.
func noRest(req *http.Request, trace *callTrace) *http.Response {
	resp := &http.Response{Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Request: req}
	endStream(resp, trace.id, errNoRest)
	return resp
}

// mediaTypeOf returns the media type of an answer as the SDK reads it: ""
// for one with parameters that are no such.
func mediaTypeOf(resp *http.Response) string {
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return ""
	}
	return mediaType
}

// emptyBody closes the body of an answer unread.
func emptyBody(resp *http.Response) {
	_ = resp.Body.Close()
	resp.Body, resp.ContentLength = http.NoBody, 0
}

// readBody reads the body of an answer up to one byte over the limit, and
// closes it.
func readBody(resp *http.Response) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMCPAnswerBytes+1))
	_ = resp.Body.Close()
	return body, err
}

// limitedBody is a body that ends at a limit.
type limitedBody struct {
	io.Reader
	io.Closer
}

// limitBody cuts a body off at the size of the largest message.
func limitBody(body io.ReadCloser) io.ReadCloser {
	return &limitedBody{Reader: io.LimitReader(body, maxMCPAnswerBytes), Closer: body}
}

// answerWith makes resp the answer of a server that fails the request with
// the given ID with failure.
func answerWith(resp *http.Response, id json.RawMessage, failure *jsonrpc.Error) {
	replaceAnswer(resp, contentTypeJSON, errorDocument(id, failure))
}

// endStream makes resp the rest of the stream a server answers the request
// with the given ID on, which fails the request with failure.
func endStream(resp *http.Response, id json.RawMessage, failure *jsonrpc.Error) {
	replaceAnswer(resp, contentTypeEvents, errorEvent(id, failure))
}

// replaceAnswer makes resp a 200 with body. What else the server said in
// the header goes with the answer, such as another session.
func replaceAnswer(resp *http.Response, mediaType string, body []byte) {
	resp.StatusCode, resp.Status = http.StatusOK, "200 OK"
	resp.Header = http.Header{"Content-Type": {mediaType}}
	resp.ContentLength = int64(len(body))
	resp.Body = io.NopCloser(bytes.NewReader(body))
}

// errorEvent is errorDocument as an event of a stream.
func errorEvent(id json.RawMessage, failure *jsonrpc.Error) []byte {
	return fmt.Appendf(nil, "data: %s\n\n", errorDocument(id, failure))
}

// errorDocument is the JSON-RPC answer that fails the request with the given
// ID with failure.
func errorDocument(id json.RawMessage, failure *jsonrpc.Error) []byte {
	doc, err := json.Marshal(struct {
		Version string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   *jsonrpc.Error  `json:"error"`
	}{"2.0", id, failure})
	if err != nil {
		// The ID was decoded from JSON; there is nothing here to fail.
		return []byte("{}")
	}
	return doc
}

// isMessage reports whether the SDK takes data for a JSON-RPC message.
func isMessage(data []byte) bool {
	_, err := jsonrpc.DecodeMessage(data)
	return err == nil
}

// errorIn returns the JSON-RPC error data is, nil when it is none.
func errorIn(data []byte) *jsonrpc.Error {
	if tooManyValues(data) {
		return nil
	}
	msg, err := jsonrpc.DecodeMessage(data)
	answer, ok := msg.(*jsonrpc.Response)
	if err != nil || !ok {
		return nil
	}
	var failure *jsonrpc.Error
	_ = errors.As(answer.Error, &failure)
	return failure
}

// messageOf says what JSON-RPC message a request carries: the ID of a call,
// nil for anything else, its method, and whether it is the answer to a
// request of the server. It reads the beginning of the body only: the SDK
// writes the ID and the method before the params.
func messageOf(req *http.Request) (call json.RawMessage, method string, answer bool) {
	if req.GetBody == nil {
		return nil, "", false
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, "", false
	}
	defer func() { _ = body.Close() }()
	dec := json.NewDecoder(body)
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return nil, "", false
	}
	var id json.RawMessage
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, "", false
		}
		switch key {
		case "method":
			_ = dec.Decode(&method)
			return id, method, false
		case "result", "error":
			return nil, "", true
		case "id":
			err = dec.Decode(&id)
		case "jsonrpc":
			err = dec.Decode(new(json.RawMessage))
		default:
			return nil, "", false
		}
		if err != nil {
			return nil, "", false
		}
	}
	return nil, "", false
}

// firstRequest returns the request that led to req over redirects, req
// itself when there was none. A redirect can turn a POST into a GET without
// a body.
func firstRequest(req *http.Request) *http.Request {
	for req.Response != nil && req.Response.Request != nil {
		req = req.Response.Request
	}
	return req
}

// isRedirect reports whether an answer sends the client elsewhere, which
// http.Client follows before anyone else sees the answer. One whose location
// is no URL cannot be followed.
func isRedirect(resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		_, err := resp.Location()
		return err == nil
	}
	return false
}

// eventBody is an event stream of a backend: the answer to a request, or the
// stream it sends notifications on. It hands the events on one at a time, and
// in place of one that would end the session it hands on an error for the
// request, and ends. The stream of notifications goes on without an event
// that has too many values, and ends its session with one that is too large.
type eventBody struct {
	body  io.ReadCloser
	lines *bufio.Reader
	// id is the ID of the request, nil for the stream of notifications, and
	// trace that of the call it is, nil for a request of ToolMesh's own: an
	// event that is no JSON-RPC message is replaced for a call only.
	id    json.RawMessage
	trace *callTrace
	// event holds the event last read, and ready what is left to hand on.
	event, ready []byte
	// err is what follows what is ready.
	err error
}

func newEventBody(body io.ReadCloser, trace *callTrace, id json.RawMessage) *eventBody {
	return &eventBody{body: body, lines: bufio.NewReader(body), trace: trace, id: id}
}

// Close implements io.Closer.
func (b *eventBody) Close() error { return b.body.Close() }

// Read implements io.Reader.
func (b *eventBody) Read(p []byte) (int, error) {
	for len(b.ready) == 0 {
		if b.err != nil {
			return 0, b.err
		}
		b.next()
	}
	n := copy(p, b.ready)
	b.ready = b.ready[n:]
	return n, nil
}

// next reads the next event and gets it ready to be handed on.
func (b *eventBody) next() {
	b.event = b.event[:0]
	for line := 0; ; {
		part, err := b.lines.ReadSlice('\n')
		if len(b.event)+len(part) > maxMCPAnswerBytes {
			b.fail(errAnswerTooLarge)
			return
		}
		b.event = append(b.event, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			// The event is not whole. The SDK learns why, and asks a server
			// that can resume the stream for the rest.
			b.err = err
			return
		}
		b.err = err
		if err != nil || len(bytes.TrimRight(b.event[line:], "\r\n")) == 0 {
			break
		}
		line = len(b.event)
	}
	event, ok := parseEvent(b.event)
	switch {
	case tooManyValues(event.data) && b.id == nil:
		b.ready = event.withoutValues()
	case tooManyValues(event.data):
		b.fail(errAnswerTooManyValues)
	case b.trace != nil && (!ok || len(event.data) > 0 && !isMessage(event.data)):
		b.trace.unusable.Store(true)
		b.fail(errAnswerUnusable)
	default:
		b.ready = b.event
	}
}

// fail ends the stream with failure as the answer to the request. On the
// stream of notifications there is none, and the SDK gets a line that is part
// of no event, over which it ends the session.
func (b *eventBody) fail(failure *jsonrpc.Error) {
	b.err = io.EOF
	if b.id == nil {
		b.ready = []byte(failure.Message + "\n\n")
		return
	}
	b.ready = errorEvent(b.id, failure)
}

// streamEvent is an event of a stream as the SDK reads it.
type streamEvent struct {
	// id is the ID the event has, "" for none.
	id string
	// data is the JSON-RPC message the event brings, empty for none.
	data []byte
}

// withoutValues returns the event in place of one with too many values that
// answers no request of its stream. The place in the stream is kept. A server
// may send the answer to a call there all the same, which then fails.
func (e streamEvent) withoutValues() []byte {
	var out []byte
	if e.id != "" {
		out = fmt.Appendf(out, "id: %s\n", e.id)
	}
	msg, err := jsonrpc.DecodeMessage(e.data)
	if answer, ok := msg.(*jsonrpc.Response); err == nil && ok {
		if id, err := json.Marshal(answer.ID.Raw()); err == nil {
			return append(out, errorEvent(id, errAnswerTooManyValues)...)
		}
	}
	return append(out, '\n')
}

// parseEvent reads an event the way the SDK does. ok is false for one that
// the SDK does not take: every line needs a colon. An event with data that
// has no name, or the name "message", brings a JSON-RPC message.
func parseEvent(event []byte) (e streamEvent, ok bool) {
	var (
		name   string
		data   []byte
		lines  int  // with data
		joined bool // data is a copy that can grow
	)
	for line := range bytes.Lines(event) {
		line = bytes.TrimRight(line, "\r\n")
		if len(line) == 0 {
			continue
		}
		key, value, found := bytes.Cut(line, []byte{':'})
		if !found {
			return streamEvent{}, false
		}
		value = bytes.TrimSpace(value)
		switch string(key) {
		case "event":
			name = string(value)
		case "id":
			e.id = string(value)
		case "data":
			lines++
			if lines == 1 {
				data = value
				continue
			}
			if !joined {
				data, joined = bytes.Clone(data), true
			}
			data = append(append(data, '\n'), value...)
		}
	}
	if name == "" || name == "message" {
		e.data = data
	}
	return e, true
}

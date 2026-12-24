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
// other two are replaced for the calls of tools only. What a server answers
// to the requests ToolMesh sends on its own, a ping or the reading of the
// tool list, is out of the callers' hands and still decides about the
// session: a server that was restarted may say with any status that it does
// not know the session, and it has to be connected again then. The watcher
// of the backend asks it soon after a call was refused (see MCPAdapter.send).

// callTrace is what the transport finds out about one attempt to call a
// tool. It travels in the context of the call, which the SDK gives every
// request it sends for the call.
type callTrace struct {
	// sent says that the call was handed to the connection. The backend may
	// have run it from then on.
	sent atomic.Bool
	// unknownSession says that the server answered the call with 404: it
	// does not know the session, and has not looked at the call.
	unknownSession atomic.Bool
	// refused is the HTTP status the backend refused the call with, 0 when
	// it did not.
	refused atomic.Int32
	// id is the ID of the call. It is set before the answer is read, and
	// not again.
	id json.RawMessage
}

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
func (t *callTrace) notTaken(err error) bool {
	if t.unknownSession.Load() {
		return errors.Is(err, mcp.ErrSessionMissing)
	}
	return !t.sent.Load() &&
		(errors.Is(err, mcp.ErrConnectionClosed) || errors.Is(err, mcp.ErrSessionMissing) || errors.Is(err, io.EOF))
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

// errCallNotDelivered marks the error of a call whose request failed as one
// that concerns the call alone.
var errCallNotDelivered = &jsonrpc.Error{Code: sdkCodeRejected, Message: "the call was not delivered"}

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
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	var (
		first = firstRequest(req)
		trace = traceOf(req.Context())
		ok    = resp.StatusCode/100 == 2
	)
	switch {
	case isRedirect(resp):
		return nil
	case isNotificationStream(first):
		if ok && mediaType == contentTypeEvents {
			// The SDK bounds the events of a stream. What it reads for a call
			// is the rest of an answer whose connection broke.
			if trace != nil && trace.id != nil {
				resp.Body = newEventBody(resp.Body, trace.id, true)
			}
			return nil
		}
		// The body is read as the SDK asks for it: a server may leave it
		// open, and the connect would wait for its end.
		resp.Body = limitBody(resp.Body)
		return nil
	case t.eventsOnly:
		// The answers of this transport come over its one stream, and the
		// SDK reads no other.
		if !ok && trace != nil {
			_ = resp.Body.Close()
			trace.refused.Store(int32(resp.StatusCode)) //nolint:gosec // three digits
			return refusal(resp.StatusCode)
		}
		resp.Body = limitBody(resp.Body)
		return nil
	}

	id := callID(first)
	if trace != nil && id != nil {
		trace.id = id
	}
	switch {
	case !ok:
		return takeRefusal(req, resp, trace, id)
	case id == nil:
		resp.Body = limitBody(resp.Body)
		return nil
	case mediaType == contentTypeEvents:
		resp.Body = newEventBody(resp.Body, id, trace != nil)
		return nil
	case mediaType == contentTypeJSON:
		return takeDocument(resp, trace, id)
	}
	if trace != nil {
		_ = resp.Body.Close()
		answerWith(resp, id, errAnswerUnusable)
		return nil
	}
	resp.Body = limitBody(resp.Body)
	return nil
}

// takeDocument is takeAnswer for a JSON document.
func takeDocument(resp *http.Response, trace *callTrace, id json.RawMessage) error {
	body, err := readBody(resp)
	switch {
	case err != nil:
		return fmt.Errorf("read the answer: %w", err)
	case len(body) > maxMCPAnswerBytes:
		answerWith(resp, id, errAnswerTooLarge)
	case trace != nil && !isMessage(body):
		answerWith(resp, id, errAnswerUnusable)
	default:
		resp.Body = io.NopCloser(bytes.NewReader(body))
	}
	return nil
}

// takeRefusal is takeAnswer for an answer with another status than a 2xx.
// One that carries a JSON-RPC error for the request is left to the SDK, and
// so is the 404 that says the server does not know the session.
func takeRefusal(req *http.Request, resp *http.Response, trace *callTrace, id json.RawMessage) error {
	body, _ := readBody(resp)
	body = body[:min(len(body), maxMCPAnswerBytes)]
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if trace == nil || isErrorAnswer(body) {
		return nil
	}
	if resp.StatusCode == http.StatusNotFound && req.Header.Get(mcpSessionHeader) != "" {
		if id != nil {
			trace.unknownSession.Store(true)
		}
		return nil
	}
	if id == nil {
		// The notice that a caller has given up a call. Nobody waits for
		// what becomes of it.
		resp.StatusCode, resp.Status = http.StatusAccepted, "202 Accepted"
		return nil
	}
	trace.refused.Store(int32(resp.StatusCode)) //nolint:gosec // three digits
	answerWith(resp, id, refusal(resp.StatusCode))
	return nil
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
	doc := errorDocument(id, failure)
	resp.StatusCode, resp.Status = http.StatusOK, "200 OK"
	resp.Header = resp.Header.Clone()
	resp.Header.Set("Content-Type", contentTypeJSON)
	resp.ContentLength = int64(len(doc))
	resp.Body = io.NopCloser(bytes.NewReader(doc))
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

// isErrorAnswer reports whether data is a JSON-RPC error that answers a
// request.
func isErrorAnswer(data []byte) bool {
	msg, err := jsonrpc.DecodeMessage(data)
	answer, ok := msg.(*jsonrpc.Response)
	return err == nil && ok && answer.Error != nil
}

// callID returns the ID of the JSON-RPC call a request carries, nil when it
// carries a notification, an answer or nothing. It reads the beginning of
// the body only: the SDK writes the ID and the method before the params.
func callID(req *http.Request) json.RawMessage {
	if req.GetBody == nil {
		return nil
	}
	body, err := req.GetBody()
	if err != nil {
		return nil
	}
	defer func() { _ = body.Close() }()
	dec := json.NewDecoder(body)
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return nil
	}
	var id json.RawMessage
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil
		}
		switch key {
		case "method":
			return id
		case "id":
			err = dec.Decode(&id)
		case "jsonrpc":
			err = dec.Decode(new(json.RawMessage))
		default:
			return nil
		}
		if err != nil {
			return nil
		}
	}
	return nil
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
// http.Client follows before anyone else sees the answer.
func isRedirect(resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return resp.Header.Get("Location") != ""
	}
	return false
}

// eventBody is the event stream a backend answers a request with. It hands
// the events on one at a time, and in place of one that would end the
// session it hands on an error for the request, and ends.
type eventBody struct {
	body  io.ReadCloser
	lines *bufio.Reader
	// id is the ID of the request, and forCall says that it is the call of
	// a tool: an event that is no JSON-RPC message is replaced for a call
	// only.
	id      json.RawMessage
	forCall bool
	// event holds the event last read, and ready what is left to hand on.
	event, ready []byte
	// err is what follows what is ready.
	err error
}

func newEventBody(body io.ReadCloser, id json.RawMessage, forCall bool) *eventBody {
	return &eventBody{body: body, lines: bufio.NewReader(body), id: id, forCall: forCall}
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
	if b.forCall && !usableEvent(b.event) {
		b.fail(errAnswerUnusable)
		return
	}
	b.ready = b.event
}

// fail ends the stream with failure as the answer to the request.
func (b *eventBody) fail(failure *jsonrpc.Error) {
	b.ready = fmt.Appendf(nil, "data: %s\n\n", errorDocument(b.id, failure))
	b.err = io.EOF
}

// usableEvent reports whether the SDK takes an event of a stream. It reads
// an event the way the SDK does: every line needs a colon, and an event with
// data that has no name, or the name "message", is a JSON-RPC message.
func usableEvent(event []byte) bool {
	var (
		name   string
		data   []byte
		joined bool // data is a copy that can grow
	)
	for line := range bytes.Lines(event) {
		line = bytes.TrimRight(line, "\r\n")
		if len(line) == 0 {
			continue
		}
		key, value, found := bytes.Cut(line, []byte{':'})
		if !found {
			return false
		}
		value = bytes.TrimSpace(value)
		switch string(key) {
		case "event":
			name = string(value)
		case "data":
			if data == nil {
				data = value
				continue
			}
			if !joined {
				data, joined = bytes.Clone(data), true
			}
			data = append(append(data, '\n'), value...)
		}
	}
	return len(data) == 0 || (name != "" && name != "message") || isMessage(data)
}

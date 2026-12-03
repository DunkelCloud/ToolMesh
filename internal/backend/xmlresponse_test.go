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
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// Example answers after the AWS API references, with example values only.
const (
	testXMLSecretKey    = "EXAMPLE-secret-access-key/K7MDENG+example" //nolint:gosec // example value, not a credential
	testXMLSessionToken = "EXAMPLE-session-token/with+base64="        //nolint:gosec // example value, not a credential
	testXMLAccessKeyID  = "ASIAEXAMPLEKEYID"

	testXMLGetSessionToken = `<GetSessionTokenResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetSessionTokenResult>
    <Credentials>
      <SessionToken>` + testXMLSessionToken + `</SessionToken>
      <SecretAccessKey>` + testXMLSecretKey + `</SecretAccessKey>
      <Expiration>2026-07-11T19:55:29.611Z</Expiration>
      <AccessKeyId>` + testXMLAccessKeyID + `</AccessKeyId>
    </Credentials>
  </GetSessionTokenResult>
  <ResponseMetadata>
    <RequestId>00000000-0000-4000-8000-000000000002</RequestId>
  </ResponseMetadata>
</GetSessionTokenResponse>`

	testXMLS3Error = `<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>NoSuchBucket</Code>
  <Message>The specified bucket does not exist</Message>
  <BucketName>example-bucket</BucketName>
  <RequestId>EXAMPLE4442587FB7D0A2F9</RequestId>
</Error>`

	testXMLSTSError = `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error>
    <Type>Sender</Type>
    <Code>InvalidClientTokenId</Code>
    <Message>The security token included in the request is invalid.</Message>
  </Error>
  <RequestId>00000000-0000-4000-8000-000000000003</RequestId>
</ErrorResponse>`

	testXMLListHead = `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>example-bucket</Name>
  <Prefix></Prefix>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>false</IsTruncated>`
	testXMLListTail = `
</ListBucketResult>`
	testXMLObjectA = `
  <Contents>
    <Key>a.txt</Key>
    <LastModified>2026-01-15T10:00:00.000Z</LastModified>
    <ETag>&quot;0123456789abcdef0123456789abcdef&quot;</ETag>
    <Size>12</Size>
    <StorageClass>STANDARD</StorageClass>
  </Contents>`
	testXMLObjectB = `
  <Contents>
    <Key>reports/b &amp; c.csv</Key>
    <Size>3400</Size>
  </Contents>`

	// testXMLSTSPath is the query API path of GetSessionToken.
	testXMLSTSPath = "/?Action=GetSessionToken&Version=2011-06-15"

	// testXMLSizeKey is the size member the ListObjects transform builds.
	testXMLSizeKey = "size"

	// testXMLSTSRoot is the root element of the GetSessionToken answer.
	testXMLSTSRoot = "GetSessionTokenResponse"

	// testXMLCredsPath is where the converted answer keeps the credentials.
	testXMLCredsPath = "$.GetSessionTokenResponse.GetSessionTokenResult.Credentials"
)

// xmlTestAdapter parses doc, a DADL with %s where its base_url goes, and
// returns an adapter for it in front of a server that answers every request
// with status and body.
func xmlTestAdapter(t *testing.T, doc string, status int, body string) *RESTAdapter {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(testHeaderContentType, "text/xml")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	spec, err := dadl.ParseBytes([]byte(fmt.Sprintf(doc, srv.URL)))
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	a, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("NewRESTAdapter: %v", err)
	}
	return a
}

// stsDADL returns a DADL with the tool get_session_token; defaults and
// response are the YAML of defaults (indented under backend) and of the
// tool's response block (indented under the tool).
func stsDADL(defaults, response string) string {
	return `
spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
requires:
  features: [xml_response]
backend:
  name: sts
  type: rest
  base_url: %s
` + defaults + `
  tools:
    get_session_token:
      method: GET
      path: "` + testXMLSTSPath + `"
` + response
}

// An STS tool with redact on SecretAccessKey and SessionToken returns
// neither, wherever the DADL puts format and redact. Without the
// conversion the tool failed: redact could not read the XML answer.
func TestRESTAdapter_XMLResponse_STSRedact(t *testing.T) {
	const creds = testXMLCredsPath + "."
	tests := []struct {
		name, defaults, response string
		wantJSONKey              string // a member of the result that must be there
	}{
		{"format and redact on the tool", "",
			`      response:
        format: xml
        redact: ["` + creds + `SecretAccessKey", "` + creds + `SessionToken"]`,
			testXMLSTSRoot},
		{"format under defaults, redact on the tool", `  defaults:
    response:
      format: xml`,
			`      response:
        redact: ["` + creds + `SecretAccessKey", "` + creds + `SessionToken"]`,
			testXMLSTSRoot},
		{"format and redact under defaults", `  defaults:
    response:
      format: xml
      redact: ["` + creds + `SecretAccessKey", "` + creds + `SessionToken"]`,
			"", testXMLSTSRoot},
		{"redact after a transform", "",
			`      response:
        format: xml
        transform: .GetSessionTokenResponse.GetSessionTokenResult.Credentials
        redact: ["$.SecretAccessKey", "$.SessionToken"]`,
			"AccessKeyId"},
		{"redact after result_path", "",
			`      response:
        format: xml
        result_path: ` + testXMLCredsPath + `
        redact: ["$.SecretAccessKey", "$.SessionToken"]`,
			"Expiration"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := xmlTestAdapter(t, stsDADL(tt.defaults, tt.response), http.StatusOK, testXMLGetSessionToken)
			result, err := a.Execute(context.Background(), "get_session_token", nil)
			if err != nil {
				t.Fatal(err)
			}
			text := resultText(t, result)
			if result.IsError {
				t.Fatalf("error result: %s", text)
			}
			for _, secret := range []string{testXMLSecretKey, testXMLSessionToken, "EXAMPLE-secret", "EXAMPLE-session"} {
				if strings.Contains(text, secret) {
					t.Errorf("%q reached the caller: %s", secret, text)
				}
			}
			if !strings.Contains(text, testXMLAccessKeyID) || !strings.Contains(text, dadl.RedactedPlaceholder) {
				t.Errorf("want the access key ID and the placeholder in the result: %s", text)
			}
			var parsed map[string]any
			if err := json.Unmarshal([]byte(text), &parsed); err != nil {
				t.Fatalf("result is not JSON: %v: %s", err, text)
			}
			if _, ok := parsed[tt.wantJSONKey]; !ok {
				t.Errorf("result lacks %q: %s", tt.wantJSONKey, text)
			}
		})
	}
}

// With redact configured, an answer that cannot be converted is never
// passed on: no path returns the XML text unredacted.
func TestRESTAdapter_XMLResponse_RedactFailsClosed(t *testing.T) {
	secret := "<SecretAccessKey>" + testXMLSecretKey + "</SecretAccessKey>"
	tests := []struct {
		name, body string
	}{
		{"a document type declaration", `<!DOCTYPE r [<!ENTITY e "x">]><r>` + secret + `</r>`},
		{"a cut-off document", `<r><Credentials>` + secret},
		{"two root elements", `<r>` + secret + `</r><r/>`},
		{"text before the document", `note ` + secret},
		{"nesting beyond the limit", strings.Repeat("<a>", dadl.MaxXMLDepth) + secret + strings.Repeat("</a>", dadl.MaxXMLDepth)},
		{"an encoding other than UTF-8", `<?xml version="1.0" encoding="ISO-8859-1"?><r>` + secret + `</r>`},
	}
	response := `      response:
        format: xml
        redact: ["` + testXMLCredsPath + `.SecretAccessKey"]`
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := xmlTestAdapter(t, stsDADL("", response), http.StatusOK, tt.body)
			result, err := a.Execute(context.Background(), "get_session_token", nil)
			if err != nil {
				t.Fatal(err)
			}
			text := resultText(t, result)
			if !result.IsError {
				t.Errorf("want an error result, got: %s", text)
			}
			if strings.Contains(text, testXMLSecretKey) {
				t.Errorf("the unredacted answer reached the caller: %s", text)
			}
		})
	}
}

// An answer that cannot be converted, on a tool without redact, is passed
// on as the API sent it, as for a JSON tool whose result_path does not fit.
func TestRESTAdapter_XMLResponse_UnconvertiblePassesWithoutRedact(t *testing.T) {
	const body = "Service temporarily unavailable"
	a := xmlTestAdapter(t, stsDADL("", "      response:\n        format: xml"), http.StatusOK, body)
	result, err := a.Execute(context.Background(), "get_session_token", nil)
	if err != nil {
		t.Fatal(err)
	}
	if text := resultText(t, result); result.IsError || text != body {
		t.Errorf("got %q (error %v), want the body as sent", text, result.IsError)
	}
}

// A tool without the new key behaves as before: the XML text is the result,
// and a tool with redact fails on it instead of passing it on.
func TestRESTAdapter_XMLResponse_WithoutFormatUnchanged(t *testing.T) {
	a := xmlTestAdapter(t, stsDADL("", ""), http.StatusOK, testXMLGetSessionToken)
	result, err := a.Execute(context.Background(), "get_session_token", nil)
	if err != nil {
		t.Fatal(err)
	}
	if text := resultText(t, result); result.IsError || text != testXMLGetSessionToken {
		t.Errorf("got %q (error %v), want the XML text as sent", text, result.IsError)
	}

	redactOnly := "      response:\n        redact: [\"" + testXMLCredsPath + ".SecretAccessKey\"]"
	a = xmlTestAdapter(t, stsDADL("", redactOnly), http.StatusOK, testXMLGetSessionToken)
	result, err = a.Execute(context.Background(), "get_session_token", nil)
	if err != nil {
		t.Fatal(err)
	}
	if text := resultText(t, result); !result.IsError || strings.Contains(text, testXMLSecretKey) {
		t.Errorf("want an error result without the secret, got %q (error %v)", text, result.IsError)
	}

	// A tool that turns format: xml of the defaults off gets the text too.
	jsonTool := "      response:\n        format: json"
	a = xmlTestAdapter(t, stsDADL("  defaults:\n    response:\n      format: xml", jsonTool), http.StatusOK, testXMLGetSessionToken)
	result, err = a.Execute(context.Background(), "get_session_token", nil)
	if err != nil {
		t.Fatal(err)
	}
	if text := resultText(t, result); result.IsError || text != testXMLGetSessionToken {
		t.Errorf("format: json: got %q (error %v), want the XML text as sent", text, result.IsError)
	}
}

// S3 ListObjectsV2 with no, one and several objects through result_path and
// transform: Contents in xml_arrays keeps the shape the same in all three.
func TestRESTAdapter_XMLResponse_ListObjects(t *testing.T) {
	const doc = `
spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
requires:
  features: [xml_response]
backend:
  name: objects
  type: rest
  base_url: %s
  defaults:
    response:
      format: xml
      xml_arrays: [Contents, CommonPrefixes]
  tools:
    list_objects:
      method: GET
      path: /example-bucket?list-type=2
      response:
        transform: '[.ListBucketResult.Contents[]? | {name: .Key, size: (.Size | tonumber)}]'
    list_raw:
      method: GET
      path: /example-bucket?list-type=2
      response:
        result_path: $.ListBucketResult.Contents
`
	tests := []struct {
		name, objects string
		want          []any
		wantRaw       string // result of list_raw; empty: the path does not match
	}{
		{"no objects", "", []any{}, ""},
		{"one object", testXMLObjectA,
			[]any{map[string]any{testParamName: "a.txt", testXMLSizeKey: 12.0}},
			`[{"ETag":"\"0123456789abcdef0123456789abcdef\"","Key":"a.txt","LastModified":"2026-01-15T10:00:00.000Z","Size":"12","StorageClass":"STANDARD"}]`},
		{"several objects", testXMLObjectA + testXMLObjectB,
			[]any{map[string]any{testParamName: "a.txt", testXMLSizeKey: 12.0}, map[string]any{testParamName: "reports/b & c.csv", testXMLSizeKey: 3400.0}},
			`[{"ETag":"\"0123456789abcdef0123456789abcdef\"","Key":"a.txt","LastModified":"2026-01-15T10:00:00.000Z","Size":"12","StorageClass":"STANDARD"},{"Key":"reports/b & c.csv","Size":"3400"}]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := xmlTestAdapter(t, doc, http.StatusOK, testXMLListHead+tt.objects+testXMLListTail)
			result, err := a.Execute(context.Background(), "list_objects", nil)
			if err != nil {
				t.Fatal(err)
			}
			text := resultText(t, result)
			var got []any
			if result.IsError || json.Unmarshal([]byte(text), &got) != nil {
				t.Fatalf("want a JSON array, got %s (error %v)", text, result.IsError)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %s, want %v", text, tt.want)
			}

			result, err = a.Execute(context.Background(), "list_raw", nil)
			if err != nil {
				t.Fatal(err)
			}
			text = resultText(t, result)
			if tt.wantRaw == "" {
				// No Contents: the path does not match, and the converted
				// answer passes as it is (as for any JSON answer).
				if !strings.HasPrefix(text, `{"ListBucketResult":`) {
					t.Errorf("got %s, want the converted answer", text)
				}
				return
			}
			var gotRaw, wantRaw any
			if json.Unmarshal([]byte(text), &gotRaw) != nil || json.Unmarshal([]byte(tt.wantRaw), &wantRaw) != nil ||
				!reflect.DeepEqual(gotRaw, wantRaw) {
				t.Errorf("result_path: got %s\nwant %s", text, tt.wantRaw)
			}
		})
	}
}

// An XML error answer is read with the errors keys: message_path and
// code_path apply to its JSON form, whether the tool's answers are XML or
// errors.format says so.
func TestRESTAdapter_XMLResponse_ErrorAnswer(t *testing.T) {
	tests := []struct {
		name, defaults, body string
		status               int
		wantCode, wantMsg    string
		wantProvider         string
	}{
		{"S3 error, response.format xml", `  defaults:
    response:
      format: xml
    errors:
      message_path: $.Error.Message
      code_path: $.Error.Code`, testXMLS3Error, http.StatusNotFound,
			dadl.ErrCodeNotFound, "The specified bucket does not exist", "NoSuchBucket"},
		{"STS error, errors.format xml", `  defaults:
    errors:
      format: xml
      message_path: $.ErrorResponse.Error.Message
      code_path: $.ErrorResponse.Error.Code`, testXMLSTSError, http.StatusForbidden,
			dadl.ErrCodeForbidden, "The security token included in the request is invalid.", "InvalidClientTokenId"},
		{"an error page that is not XML", `  defaults:
    response:
      format: xml
    errors:
      message_path: $.Error.Message`, "<html>Bad Gateway<br></html>", http.StatusBadGateway,
			dadl.ErrCodeUnavailable, "<html>Bad Gateway<br></html>", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := xmlTestAdapter(t, stsDADL(tt.defaults, ""), tt.status, tt.body)
			result, err := a.Execute(context.Background(), "get_session_token", nil)
			if err != nil {
				t.Fatal(err)
			}
			if !result.IsError {
				t.Fatalf("want an error result, got %s", resultText(t, result))
			}
			apiErr := apiErrorFromMetadata(result)
			if apiErr == nil {
				t.Fatalf("no error metadata: %v", result.Metadata)
			}
			if apiErr.Code != tt.wantCode || apiErr.Message != tt.wantMsg || apiErr.ProviderCode != tt.wantProvider {
				t.Errorf("got code %q message %q provider %q; want %q %q %q",
					apiErr.Code, apiErr.Message, apiErr.ProviderCode, tt.wantCode, tt.wantMsg, tt.wantProvider)
			}
		})
	}
}

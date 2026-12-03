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

package dadl

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

// Element names the AWS list answers use for their items.
const (
	testXMLContents       = "Contents"
	testXMLCommonPrefixes = "CommonPrefixes"
	testXMLMember         = "member"
)

// Literals the XML tests assert on more than once.
const (
	testWantNotWellFormed = "not well-formed XML"
	testWantDoctype       = "document type declaration"
	testWantNotLocalName  = "is not the local name of an element"
	testS3MessagePath     = "$.Error.Message"
	testRedactMemberField = "$.R.Users.member.Password"
)

// Example answers after the AWS API references, with example values only.
const (
	// S3 ListObjectsV2 of an empty prefix: no Contents element at all.
	testS3ListNone = `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>example-bucket</Name>
  <Prefix>logs/</Prefix>
  <KeyCount>0</KeyCount>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>false</IsTruncated>
</ListBucketResult>`

	testS3ListOne = `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>example-bucket</Name>
  <Prefix></Prefix>
  <KeyCount>1</KeyCount>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>false</IsTruncated>
  <Contents>
    <Key>sample.jpg</Key>
    <LastModified>2026-01-15T10:00:00.000Z</LastModified>
    <ETag>&quot;0123456789abcdef0123456789abcdef&quot;</ETag>
    <Size>434234</Size>
    <StorageClass>STANDARD</StorageClass>
  </Contents>
</ListBucketResult>`

	testS3ListSeveral = `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>example-bucket</Name>
  <Prefix>photos/</Prefix>
  <Delimiter>/</Delimiter>
  <KeyCount>3</KeyCount>
  <MaxKeys>2</MaxKeys>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>EXAMPLE-continuation-token</NextContinuationToken>
  <Contents>
    <Key>photos/a.jpg</Key>
    <Size>100</Size>
  </Contents>
  <Contents>
    <Key>photos/b &amp; c.jpg</Key>
    <Size>0200</Size>
  </Contents>
  <CommonPrefixes>
    <Prefix>photos/2026/</Prefix>
  </CommonPrefixes>
</ListBucketResult>`

	testIAMListUsers = `<ListUsersResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <ListUsersResult>
    <Users>
      <member>
        <UserId>AIDAEXAMPLEUSERID0001</UserId>
        <Path>/division_abc/</Path>
        <UserName>example-user-1</UserName>
        <Arn>arn:aws:iam::123456789012:user/division_abc/example-user-1</Arn>
        <CreateDate>2026-01-05T19:38:48Z</CreateDate>
        <PasswordLastUsed>2026-02-08T21:47:36Z</PasswordLastUsed>
      </member>
      <member>
        <UserId>AIDAEXAMPLEUSERID0002</UserId>
        <Path>/</Path>
        <UserName>example-user-2</UserName>
        <Arn>arn:aws:iam::123456789012:user/example-user-2</Arn>
        <CreateDate>2026-01-06T08:00:00Z</CreateDate>
      </member>
    </Users>
    <IsTruncated>false</IsTruncated>
  </ListUsersResult>
  <ResponseMetadata>
    <RequestId>00000000-0000-4000-8000-000000000001</RequestId>
  </ResponseMetadata>
</ListUsersResponse>`

	testIAMListOneUser = `<ListUsersResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <ListUsersResult>
    <Users>
      <member>
        <UserName>example-user-1</UserName>
      </member>
    </Users>
    <IsTruncated>false</IsTruncated>
  </ListUsersResult>
</ListUsersResponse>`

	testSTSSecretKey    = "EXAMPLE-secret-access-key/K7MDENG+example" //nolint:gosec // example value, not a credential
	testSTSSessionToken = "EXAMPLE-session-token/with+base64="        //nolint:gosec // example value, not a credential

	testSTSGetSessionToken = `<GetSessionTokenResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetSessionTokenResult>
    <Credentials>
      <SessionToken>` + testSTSSessionToken + `</SessionToken>
      <SecretAccessKey>` + testSTSSecretKey + `</SecretAccessKey>
      <Expiration>2026-07-11T19:55:29.611Z</Expiration>
      <AccessKeyId>ASIAEXAMPLEKEYID</AccessKeyId>
    </Credentials>
  </GetSessionTokenResult>
  <ResponseMetadata>
    <RequestId>00000000-0000-4000-8000-000000000002</RequestId>
  </ResponseMetadata>
</GetSessionTokenResponse>`

	testS3Error = `<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>NoSuchKey</Code>
  <Message>The specified key does not exist.</Message>
  <Key>photos/missing.jpg</Key>
  <RequestId>EXAMPLE4442587FB7D0A2F9</RequestId>
</Error>`

	testIAMError = `<ErrorResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/">
  <Error>
    <Type>Sender</Type>
    <Code>NoSuchEntity</Code>
    <Message>The user with name example-user-3 cannot be found.</Message>
  </Error>
  <RequestId>00000000-0000-4000-8000-000000000003</RequestId>
</ErrorResponse>`
)

// assertJSONEqual compares got with the JSON text want as values, so that
// key order and spacing do not matter.
func assertJSONEqual(t *testing.T, got []byte, want string) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("result is not JSON: %v\n%s", err, got)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("bad want JSON: %v", err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("JSON mismatch\n got: %s\nwant: %s", got, want)
	}
}

func TestXMLToJSON_AWSAnswers(t *testing.T) {
	s3Arrays := []string{testXMLContents, testXMLCommonPrefixes}
	tests := []struct {
		name   string
		xml    string
		arrays []string
		want   string
	}{
		{
			name:   "S3 ListObjectsV2 without objects",
			xml:    testS3ListNone,
			arrays: s3Arrays,
			want: `{"ListBucketResult": {"Name": "example-bucket", "Prefix": "logs/", "KeyCount": "0",
				"MaxKeys": "1000", "IsTruncated": "false"}}`,
		},
		{
			name:   "S3 ListObjectsV2 with one object",
			xml:    testS3ListOne,
			arrays: s3Arrays,
			want: `{"ListBucketResult": {"Name": "example-bucket", "Prefix": "", "KeyCount": "1",
				"MaxKeys": "1000", "IsTruncated": "false",
				"Contents": [{"Key": "sample.jpg", "LastModified": "2026-01-15T10:00:00.000Z",
					"ETag": "\"0123456789abcdef0123456789abcdef\"", "Size": "434234", "StorageClass": "STANDARD"}]}}`,
		},
		{
			name:   "S3 ListObjectsV2 with one object, Contents not listed in xml_arrays",
			xml:    testS3ListOne,
			arrays: nil,
			want: `{"ListBucketResult": {"Name": "example-bucket", "Prefix": "", "KeyCount": "1",
				"MaxKeys": "1000", "IsTruncated": "false",
				"Contents": {"Key": "sample.jpg", "LastModified": "2026-01-15T10:00:00.000Z",
					"ETag": "\"0123456789abcdef0123456789abcdef\"", "Size": "434234", "StorageClass": "STANDARD"}}}`,
		},
		{
			name:   "S3 ListObjectsV2 with several objects and a common prefix",
			xml:    testS3ListSeveral,
			arrays: s3Arrays,
			want: `{"ListBucketResult": {"Name": "example-bucket", "Prefix": "photos/", "Delimiter": "/",
				"KeyCount": "3", "MaxKeys": "2", "IsTruncated": "true",
				"NextContinuationToken": "EXAMPLE-continuation-token",
				"Contents": [{"Key": "photos/a.jpg", "Size": "100"}, {"Key": "photos/b & c.jpg", "Size": "0200"}],
				"CommonPrefixes": [{"Prefix": "photos/2026/"}]}}`,
		},
		{
			name:   "S3 ListObjectsV2 with several objects, repeated elements become an array anyway",
			xml:    testS3ListSeveral,
			arrays: nil,
			want: `{"ListBucketResult": {"Name": "example-bucket", "Prefix": "photos/", "Delimiter": "/",
				"KeyCount": "3", "MaxKeys": "2", "IsTruncated": "true",
				"NextContinuationToken": "EXAMPLE-continuation-token",
				"Contents": [{"Key": "photos/a.jpg", "Size": "100"}, {"Key": "photos/b & c.jpg", "Size": "0200"}],
				"CommonPrefixes": {"Prefix": "photos/2026/"}}}`,
		},
		{
			name:   "IAM ListUsers with two users",
			xml:    testIAMListUsers,
			arrays: []string{testXMLMember},
			want: `{"ListUsersResponse": {
				"ListUsersResult": {"IsTruncated": "false", "Users": {"member": [
					{"UserId": "AIDAEXAMPLEUSERID0001", "Path": "/division_abc/", "UserName": "example-user-1",
					 "Arn": "arn:aws:iam::123456789012:user/division_abc/example-user-1",
					 "CreateDate": "2026-01-05T19:38:48Z", "PasswordLastUsed": "2026-02-08T21:47:36Z"},
					{"UserId": "AIDAEXAMPLEUSERID0002", "Path": "/", "UserName": "example-user-2",
					 "Arn": "arn:aws:iam::123456789012:user/example-user-2", "CreateDate": "2026-01-06T08:00:00Z"}]}},
				"ResponseMetadata": {"RequestId": "00000000-0000-4000-8000-000000000001"}}}`,
		},
		{
			name:   "IAM ListUsers with one user stays a list",
			xml:    testIAMListOneUser,
			arrays: []string{testXMLMember},
			want: `{"ListUsersResponse": {"ListUsersResult": {"IsTruncated": "false",
				"Users": {"member": [{"UserName": "example-user-1"}]}}}}`,
		},
		{
			name: "STS GetSessionToken",
			xml:  testSTSGetSessionToken,
			want: `{"GetSessionTokenResponse": {
				"GetSessionTokenResult": {"Credentials": {"SessionToken": "` + testSTSSessionToken + `",
					"SecretAccessKey": "` + testSTSSecretKey + `", "Expiration": "2026-07-11T19:55:29.611Z",
					"AccessKeyId": "ASIAEXAMPLEKEYID"}},
				"ResponseMetadata": {"RequestId": "00000000-0000-4000-8000-000000000002"}}}`,
		},
		{
			name: "S3 error",
			xml:  testS3Error,
			want: `{"Error": {"Code": "NoSuchKey", "Message": "The specified key does not exist.",
				"Key": "photos/missing.jpg", "RequestId": "EXAMPLE4442587FB7D0A2F9"}}`,
		},
		{
			name: "IAM error",
			xml:  testIAMError,
			want: `{"ErrorResponse": {"Error": {"Type": "Sender", "Code": "NoSuchEntity",
				"Message": "The user with name example-user-3 cannot be found."},
				"RequestId": "00000000-0000-4000-8000-000000000003"}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := XMLToJSON([]byte(tt.xml), XMLOptions{Arrays: tt.arrays})
			if err != nil {
				t.Fatalf("XMLToJSON: %v", err)
			}
			assertJSONEqual(t, got, tt.want)
		})
	}
}

func TestXMLToJSON_Mapping(t *testing.T) {
	tests := []struct {
		name   string
		xml    string
		arrays []string
		want   string
	}{
		{"attributes get the @ prefix", `<r id="7" kind="a"><v>x</v></r>`, nil,
			`{"r": {"@id": "7", "@kind": "a", "v": "x"}}`},
		{"text next to attributes goes under #text", `<Size unit="bytes"> 12 </Size>`, nil,
			`{"Size": {"@unit": "bytes", "#text": " 12 "}}`},
		{"white space next to attributes is dropped", `<r a="1">  </r>`, nil,
			`{"r": {"@a": "1"}}`},
		{"mixed content joins the text pieces", `<p>Access <b>denied</b> now</p>`, nil,
			`{"p": {"b": "denied", "#text": "Access  now"}}`},
		{"white space between child elements is dropped", "<r>\n  <a>1</a>\n  <b>2</b>\n</r>", nil,
			`{"r": {"a": "1", "b": "2"}}`},
		{"leaf text keeps its white space", `<r><Key> padded key </Key></r>`, nil,
			`{"r": {"Key": " padded key "}}`},
		{"empty elements are empty strings", `<r><a/><b></b></r>`, nil,
			`{"r": {"a": "", "b": ""}}`},
		{"an empty root is an empty string", `<r/>`, nil, `{"r": ""}`},
		{"entities and character references are decoded", `<r>&lt;&gt;&amp;&apos;&quot;&#65;&#x42;</r>`, nil,
			`{"r": "<>&'\"AB"}`},
		{"CDATA is text", `<r><![CDATA[<not-an-element> & more]]></r>`, nil,
			`{"r": "<not-an-element> & more"}`},
		{"comments and processing instructions are skipped", `<?xml version="1.0"?><!-- c --><r><?pi x?><a>1</a><!-- c --></r>`, nil,
			`{"r": {"a": "1"}}`},
		{"namespace prefixes and declarations are dropped",
			`<s:r xmlns:s="urn:example:s" xmlns="urn:example:d" xmlns:x="urn:example:x"><s:a x:id="1">v</s:a><b>w</b></s:r>`, nil,
			`{"r": {"a": {"@id": "1", "#text": "v"}, "b": "w"}}`},
		{"elements equal after dropping the prefix are repeated elements",
			`<r xmlns:p="urn:example:p" xmlns:q="urn:example:q"><p:a>1</p:a><q:a>2</q:a></r>`, nil,
			`{"r": {"a": ["1", "2"]}}`},
		{"of two attributes with one local name the first is kept",
			`<r xmlns:p="urn:example:p" xmlns:q="urn:example:q" p:id="first" q:id="second"/>`, nil,
			`{"r": {"@id": "first"}}`},
		{"repeated elements apart from each other form one array", `<r><a>1</a><b>x</b><a>2</a><a>3</a></r>`, nil,
			`{"r": {"a": ["1", "2", "3"], "b": "x"}}`},
		{"an element in xml_arrays is an array at any depth", `<r><a><item>1</item></a><b><c><item>2</item></c></b></r>`, []string{"item"},
			`{"r": {"a": {"item": ["1"]}, "b": {"c": {"item": ["2"]}}}}`},
		{"the root element follows xml_arrays too", `<r>1</r>`, []string{"r"}, `{"r": ["1"]}`},
		{"values stay strings", `<r><n>0123</n><t>true</t><f>1e3</f></r>`, nil,
			`{"r": {"n": "0123", "t": "true", "f": "1e3"}}`},
		{"a UTF-8 byte order mark is skipped", "\xef\xbb\xbf<r>1</r>", nil, `{"r": "1"}`},
		{"non-ASCII text stays as it is", `<r>Grüße – ☃</r>`, nil, `{"r": "Grüße – ☃"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := XMLToJSON([]byte(tt.xml), XMLOptions{Arrays: tt.arrays})
			if err != nil {
				t.Fatalf("XMLToJSON: %v", err)
			}
			assertJSONEqual(t, got, tt.want)
		})
	}
}

// The JSON keeps the API's text readable: &, < and > are not escaped as
// &, < and >, which a model may copy wrongly.
func TestXMLToJSON_NoHTMLEscaping(t *testing.T) {
	got, err := XMLToJSON([]byte(`<r>a &amp; &lt;b&gt;</r>`), XMLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"r":"a & <b>"}` {
		t.Errorf("got %s", got)
	}
}

// nestedXML returns a document whose elements nest depth deep.
func nestedXML(depth int) string {
	return strings.Repeat("<a>", depth) + "x" + strings.Repeat("</a>", depth)
}

// The billion laughs document: ten entities, each ten times the one before.
const testBillionLaughs = `<?xml version="1.0"?>
<!DOCTYPE lolz [
 <!ENTITY lol "lol">
 <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
 <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
 <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
 <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
 <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
 <!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">
 <!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">
 <!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">
 <!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">
]>
<lolz>&lol9;</lolz>`

// An external entity that would read a local file.
const testExternalEntity = `<?xml version="1.0"?>
<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<r>&xxe;</r>`

func TestXMLToJSON_Refuses(t *testing.T) {
	wide := "<r>" + strings.Repeat("<a/>", MaxXMLNodes) + "</r>"
	manyAttrs := "<r>" + strings.Repeat(`<a b="" c=""/>`, MaxXMLNodes/3+1) + "</r>"
	tests := []struct {
		name string
		body string
		want string // part of the error message
	}{
		{"JSON", `{"Error": "x"}`, "not XML: it starts with text"},
		{"plain text", `Service Unavailable`, "not XML: it starts with text"},
		{"HTML with an unclosed tag", `<html><body><p>Bad Gateway<br></body></html>`, testWantNotWellFormed},
		{"a cut-off document", `<r><a>1</a><b>`, testWantNotWellFormed},
		{"mismatched tags", `<r><a>1</b></r>`, testWantNotWellFormed},
		{"two root elements", `<r>1</r><r>2</r>`, "more than one root element"},
		{"text after the root element", `<r>1</r>trailing`, "text after its root element"},
		{"no root element", `<?xml version="1.0"?><!-- nothing -->`, "no XML root element"},
		{"billion laughs", testBillionLaughs, testWantDoctype},
		{"external entity", testExternalEntity, testWantDoctype},
		{"external DTD", `<!DOCTYPE r SYSTEM "http://example.com/r.dtd"><r/>`, testWantDoctype},
		{"an undeclared entity", `<r>&lol;</r>`, testWantNotWellFormed},
		{"an encoding other than UTF-8", `<?xml version="1.0" encoding="ISO-8859-1"?><r>caf` + "\xe9" + `</r>`, testWantNotWellFormed},
		{"invalid UTF-8", "<r>\xff\xfe</r>", testWantNotWellFormed},
		{"nesting beyond the limit", nestedXML(MaxXMLDepth + 1), fmt.Sprintf("more than %d deep", MaxXMLDepth)},
		{"too many elements", wide, fmt.Sprintf("more than %d elements and attributes", MaxXMLNodes)},
		{"too many attributes", manyAttrs, fmt.Sprintf("more than %d elements and attributes", MaxXMLNodes)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := XMLToJSON([]byte(tt.body), XMLOptions{})
			if err == nil {
				t.Fatalf("XMLToJSON accepted the document: %.300s", got)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to contain %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "lollol") {
				t.Errorf("the error carries expanded entity text: %.200s", err)
			}
		})
	}
}

// FuzzXMLToJSON feeds the converter arbitrary bytes: it must not panic, and
// whatever it accepts must come out as a JSON object with one member.
func FuzzXMLToJSON(f *testing.F) {
	for _, seed := range []string{testS3ListSeveral, testIAMListUsers, testSTSGetSessionToken, testS3Error,
		testBillionLaughs, `<r a="1" xmlns:p="urn:x" p:a="2">t<c/>u</r>`, `<![CDATA[x]]>`, "\xef\xbb\xbf<r/>", `<r>&#0;</r>`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		out, err := XMLToJSON(body, XMLOptions{Arrays: []string{testXMLMember}})
		if err != nil {
			return
		}
		var doc map[string]any
		if err := json.Unmarshal(out, &doc); err != nil {
			t.Fatalf("output is not a JSON object: %v: %s", err, out)
		}
		if len(doc) != 1 {
			t.Fatalf("output has %d top-level members: %s", len(doc), out)
		}
	})
}

func TestXMLToJSON_Limits(t *testing.T) {
	if _, err := XMLToJSON([]byte(nestedXML(MaxXMLDepth)), XMLOptions{}); err != nil {
		t.Errorf("nesting at the limit must convert: %v", err)
	}
	// The root element and MaxXMLNodes-1 children: exactly at the limit.
	atLimit := "<r>" + strings.Repeat("<a/>", MaxXMLNodes-1) + "</r>"
	if _, err := XMLToJSON([]byte(atLimit), XMLOptions{}); err != nil {
		t.Errorf("a document with exactly %d elements must convert: %v", MaxXMLNodes, err)
	}
}

// encoding/xml itself does not expand an entity a DTD declares: the
// conversion refuses the DTD before it gets there, and these tests show that
// the decoder it reads with would not expand the entities either, and does
// not fetch an external DTD.
func TestXMLDecoder_DoesNotExpandEntities(t *testing.T) {
	for name, doc := range map[string]string{"billion laughs": testBillionLaughs, "external entity": testExternalEntity} {
		t.Run(name, func(t *testing.T) {
			dec := newXMLDecoder([]byte(doc))
			var text strings.Builder
			var err error
			for {
				var tok xml.Token
				tok, err = dec.Token()
				if err != nil {
					break
				}
				if cd, ok := tok.(xml.CharData); ok {
					text.Write(cd)
				}
			}
			if errors.Is(err, io.EOF) {
				t.Fatal("the decoder read the entity reference without an error")
			}
			if !strings.Contains(err.Error(), "invalid character entity") {
				t.Errorf("error = %v, want an invalid character entity", err)
			}
			if strings.Contains(text.String(), "lol") || strings.Contains(text.String(), "root:") {
				t.Errorf("the decoder expanded an entity: %.200s", text.String())
			}
		})
	}

	var fetched atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetched.Add(1)
		_, _ = w.Write([]byte(`<!ENTITY ext "fetched">`))
	}))
	defer srv.Close()
	doc := `<!DOCTYPE r SYSTEM "` + srv.URL + `/r.dtd"><r>&ext;</r>`
	if _, err := XMLToJSON([]byte(doc), XMLOptions{}); err == nil {
		t.Error("a document with an external DTD was converted")
	}
	dec := newXMLDecoder([]byte(doc))
	for {
		if _, err := dec.Token(); err != nil {
			break
		}
	}
	if n := fetched.Load(); n != 0 {
		t.Errorf("the external DTD was fetched %d times", n)
	}
}

func TestEffectiveXMLOptions(t *testing.T) {
	xmlBlock := func(arrays ...string) *ResponseConfig {
		return &ResponseConfig{Format: ResponseFormatXML, XMLArrays: arrays}
	}
	tests := []struct {
		name       string
		tool, defs *ResponseConfig
		wantXML    bool
		wantArrays []string
	}{
		{"no response blocks", nil, nil, false, nil},
		{"json by default", &ResponseConfig{ResultPath: "$.x"}, nil, false, nil},
		{"xml on the tool", xmlBlock(testXMLContents), nil, true, []string{testXMLContents}},
		{"xml under defaults, no tool block", nil, xmlBlock(testXMLMember), true, []string{testXMLMember}},
		{"xml under defaults survives a tool block without format",
			&ResponseConfig{Transform: ".", XMLArrays: []string{testXMLContents}}, xmlBlock(testXMLMember),
			true, []string{testXMLMember, testXMLContents}},
		{"duplicates collapse", xmlBlock(testXMLMember), xmlBlock(testXMLMember), true, []string{testXMLMember}},
		{"format json on the tool turns xml under defaults off",
			&ResponseConfig{Format: ResponseFormatJSON}, xmlBlock(testXMLMember), false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts, isXML := EffectiveXMLOptions(tt.tool, tt.defs)
			if isXML != tt.wantXML {
				t.Fatalf("isXML = %v, want %v", isXML, tt.wantXML)
			}
			if !reflect.DeepEqual(opts.Arrays, tt.wantArrays) {
				t.Errorf("arrays = %v, want %v", opts.Arrays, tt.wantArrays)
			}
		})
	}
}

func TestErrorXMLOptions(t *testing.T) {
	xmlResp := &ResponseConfig{Format: ResponseFormatXML, XMLArrays: []string{testXMLMember}}
	tests := []struct {
		name       string
		cfg        *ErrorConfig
		tool       *ResponseConfig
		wantXML    bool
		wantArrays []string
	}{
		{"no errors block", nil, xmlResp, false, nil},
		{"errors.format xml with JSON answers", &ErrorConfig{Format: ResponseFormatXML}, nil, true, nil},
		{"no errors.format follows the answers", &ErrorConfig{}, xmlResp, true, []string{testXMLMember}},
		{"no errors.format with JSON answers", &ErrorConfig{}, nil, false, nil},
		{"errors.format json wins", &ErrorConfig{Format: ResponseFormatJSON}, xmlResp, false, nil},
		{"errors.format text wins", &ErrorConfig{Format: "text"}, xmlResp, false, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts, isXML := ErrorXMLOptions(tt.cfg, tt.tool, nil)
			if isXML != tt.wantXML || !reflect.DeepEqual(opts.Arrays, tt.wantArrays) {
				t.Errorf("= (%v, %v), want (%v, %v)", opts.Arrays, isXML, tt.wantArrays, tt.wantXML)
			}
		})
	}
}

func TestErrorMapper_ReadXML(t *testing.T) {
	tests := []struct {
		name         string
		cfg          ErrorConfig
		readXML      bool
		body         string
		wantMessage  string
		wantProvider string
	}{
		{"S3 error", ErrorConfig{MessagePath: testS3MessagePath, CodePath: "$.Error.Code"}, true, testS3Error,
			"The specified key does not exist.", "NoSuchKey"},
		{"IAM error", ErrorConfig{MessagePath: "$.ErrorResponse.Error.Message", CodePath: "$.ErrorResponse.Error.Code"}, true, testIAMError,
			"The user with name example-user-3 cannot be found.", "NoSuchEntity"},
		{"an answer that is not XML is read as before", ErrorConfig{MessagePath: testJSONPathMessage}, true, `{"message": "from JSON"}`,
			"from JSON", ""},
		{"a proxy page that is neither is the message", ErrorConfig{MessagePath: testS3MessagePath}, true, `<html><body>Bad Gateway<br></body></html>`,
			`<html><body>Bad Gateway<br></body></html>`, ""},
		{"without ReadXML the XML answer is the message", ErrorConfig{MessagePath: testS3MessagePath, CodePath: "$.Error.Code"}, false, testS3Error,
			testS3Error, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := NewErrorMapper(tt.cfg)
			if tt.readXML {
				m.ReadXML(XMLOptions{})
			}
			err, _ := m.CheckResponse(http.StatusNotFound, []byte(tt.body))
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("CheckResponse = %v, want an APIError", err)
			}
			if apiErr.Message != tt.wantMessage || apiErr.ProviderCode != tt.wantProvider {
				t.Errorf("message %q, provider code %q; want %q, %q", apiErr.Message, apiErr.ProviderCode, tt.wantMessage, tt.wantProvider)
			}
			if apiErr.Code != ErrCodeNotFound {
				t.Errorf("code = %q, want %q", apiErr.Code, ErrCodeNotFound)
			}
		})
	}
}

func TestRedactXMLResult(t *testing.T) {
	const (
		oneMember  = `{"R": {"Users": {"member": {"Name": "a", "Password": "p1"}}}}`
		twoMembers = `{"R": {"Users": {"member": [{"Name": "a", "Password": "p1"}, {"Name": "b", "Password": "p2"}]}}}`
		redacted   = `"[REDACTED]"`
	)
	tests := []struct {
		name string
		body string
		path string
		want string
	}{
		{"a name meets an element that occurs once", oneMember, testRedactMemberField,
			`{"R": {"Users": {"member": {"Name": "a", "Password": ` + redacted + `}}}}`},
		{"a name meets an element that repeats", twoMembers, testRedactMemberField,
			`{"R": {"Users": {"member": [{"Name": "a", "Password": ` + redacted + `}, {"Name": "b", "Password": ` + redacted + `}]}}}`},
		{"[*] after an element that occurs once", oneMember, "$.R.Users.member[*].Password",
			`{"R": {"Users": {"member": {"Name": "a", "Password": ` + redacted + `}}}}`},
		{"[*] after an element that repeats", twoMembers, "$.R.Users.member[*].Password",
			`{"R": {"Users": {"member": [{"Name": "a", "Password": ` + redacted + `}, {"Name": "b", "Password": ` + redacted + `}]}}}`},
		{"[0] after an element that occurs once", oneMember, "$.R.Users.member[0].Password",
			`{"R": {"Users": {"member": {"Name": "a", "Password": ` + redacted + `}}}}`},
		{"[-1] after an element that repeats takes the last only", twoMembers, "$.R.Users.member[-1].Password",
			`{"R": {"Users": {"member": [{"Name": "a", "Password": "p1"}, {"Name": "b", "Password": ` + redacted + `}]}}}`},
		{"[1] after an element that occurs once matches nothing", oneMember, "$.R.Users.member[1].Password", oneMember},
		{"[*] on a string that occurs once", `{"R": {"Key": "k"}}`, "$.R.Key[*]", `{"R": {"Key": ` + redacted + `}}`},
		{"a whole element that repeats", twoMembers, "$.R.Users.member", `{"R": {"Users": {"member": ` + redacted + `}}}`},
		{"an absent element is a no-op", oneMember, "$.R.Groups.member.Password", oneMember},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := RedactXMLResult([]byte(tt.body), []string{tt.path})
			if err != nil {
				t.Fatal(err)
			}
			assertJSONEqual(t, got, tt.want)
		})
	}

	// RedactResult keeps the JSON reading: a name does not reach into an array.
	got, err := RedactResult([]byte(twoMembers), []string{testRedactMemberField})
	if err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, got, twoMembers)
}

// The STS answer converted and redacted: neither the secret key nor the
// session token survives, the access key ID does.
func TestRedactXMLResult_STSGetSessionToken(t *testing.T) {
	converted, err := XMLToJSON([]byte(testSTSGetSessionToken), XMLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const creds = "$.GetSessionTokenResponse.GetSessionTokenResult.Credentials."
	got, err := RedactXMLResult(converted, []string{creds + "SecretAccessKey", creds + "SessionToken"})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{testSTSSecretKey, testSTSSessionToken, "EXAMPLE-secret", "EXAMPLE-session"} {
		if strings.Contains(string(got), secret) {
			t.Errorf("%q survived redaction: %s", secret, got)
		}
	}
	if !strings.Contains(string(got), "ASIAEXAMPLEKEYID") {
		t.Errorf("the access key ID is gone: %s", got)
	}
}

func TestParseBytes_XMLResponse(t *testing.T) {
	const head = `
spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
%s
backend:
  name: objects
  type: rest
  base_url: https://s3.example.com
%s
  tools:
    list_objects:
      method: GET
      path: /bucket?list-type=2
%s
`
	const requires = "requires:\n  features: [xml_response]"
	const xmlDefaults = "  defaults:\n    response:\n      format: xml"
	tests := []struct {
		name               string
		requires, defaults string
		tool               string
		wantErr            string
	}{
		{"format xml on the tool", requires, "",
			"      response:\n        format: xml\n        xml_arrays: [Contents, CommonPrefixes]", ""},
		{"format xml under defaults", requires,
			"  defaults:\n    response:\n      format: xml\n      xml_arrays: [member]", "", ""},
		{"xml_arrays on a tool under xml defaults", requires,
			xmlDefaults,
			"      response:\n        transform: .\n        xml_arrays: [Contents]", ""},
		{"format json without the feature", "", "", "      response:\n        format: json", ""},
		{"errors.format xml without the feature", "", "",
			"      errors:\n        format: xml\n        message_path: $.Error.Message", ""},
		{"format xml on the tool without the feature", "", "",
			"      response:\n        format: xml", `tool "list_objects" declares response format: xml, so requires.features must list "xml_response"`},
		{"format xml under defaults without the feature", "",
			xmlDefaults, "", `defaults.response declares response format: xml`},
		{"an unknown format", requires, "",
			"      response:\n        format: yaml", `format must be json or xml; got "yaml"`},
		{"xml_arrays with format json", requires, "",
			"      response:\n        format: json\n        xml_arrays: [Contents]", "cannot be combined with format: json"},
		{"xml_arrays without format xml", requires, "",
			"      response:\n        xml_arrays: [Contents]", "needs format: xml"},
		{"xml_arrays with a namespace prefix", requires, "",
			"      response:\n        format: xml\n        xml_arrays: [\"s3:Contents\"]", testWantNotLocalName},
		{"xml_arrays with an attribute", requires, "",
			"      response:\n        format: xml\n        xml_arrays: [\"@id\"]", testWantNotLocalName},
		{"an empty xml_arrays entry", requires, "",
			"      response:\n        format: xml\n        xml_arrays: [\"\"]", testWantNotLocalName},
		{"a binary tool under a defaults redact list", requires,
			"  defaults:\n    response:\n      format: xml\n      redact: [$.x]",
			"      response:\n        binary: true", "cannot take defaults.response.redact"},
		{"a file_url tool under a defaults redact list", "",
			"  defaults:\n    response:\n      redact: [$.x]",
			"      response:\n        type: file_url", "cannot take defaults.response.redact"},
		{"a binary tool without a defaults redact list", requires,
			xmlDefaults,
			"      response:\n        binary: true", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := fmt.Sprintf(head, tt.requires, tt.defaults, tt.tool)
			spec, err := ParseBytes([]byte(doc))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("ParseBytes: %v", err)
				}
				if len(spec.Warnings) != 0 {
					t.Errorf("unexpected warnings: %v", spec.Warnings)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

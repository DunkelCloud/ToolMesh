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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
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
	testS3CodePath        = "$.Error.Code"
	testRedactMemberField = "$.R.Users.member.Password"
	testRedactAnyPassword = "$[*].Password"
	testRedactMemberStar  = "$.R.Users.member.*.Password"
	testRedactTextPath    = "$.R.Secret.#text"
	testRedactAll         = "$[*]"
	testGroupPath         = "$.R.Group"
	testKeyPath           = "$.R.Group.Key"
	testRedactAnySecret   = "$[*].Secret"
	testRedactDottedPath  = "$.R.Secret.Key"
	testDottedMember      = `{"R": {"Secret.Key": "s", "Other": "x"}}`
	testPlainText         = `{"R": {"Secret": "s"}}`
	testRedactSecret      = "$.Secret"
	testRedactStarSecret  = "$.*.Secret"
	testKeyAllPath        = "$.R.Group.Key[*]"
	testOneKey            = `{"R": {"Keys": {"Key": {"Id": "a", "Secret": "s1"}}}}`
	testTwoKeys           = `{"R": {"Keys": {"Key": [{"Id": "a", "Secret": "s1"}, {"Id": "b", "Secret": "s2"}]}}}`
	testKeyListPath       = "$.R.Keys.Key"
	testKeyListAll        = "$.R.Keys.Key[*]"
	testOneKeyObject      = `{"Id": "a", "Secret": "s1"}`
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

// The error of an answer that cannot be converted reaches the caller when a
// tool with redact fails on it: it must not quote the answer, wherever the
// decoder stopped.
func TestXMLToJSON_ErrorsQuoteNoText(t *testing.T) {
	const secret = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY" //nolint:gosec // example value from the AWS docs, not a credential
	tests := []struct {
		name, body string
		wantLine   bool
	}{
		{"an ampersand before the secret", `<R><SecretAccessKey>abc&` + secret + `</SecretAccessKey></R>`, true},
		{"the secret as an unknown entity", "<R>\n<SecretAccessKey>&" + secret + `;</SecretAccessKey></R>`, true},
		{"the secret as an element that is not closed", `<R><` + secret + `></R>`, true},
		{"the secret as an attribute without quotes", `<R a=` + secret + `></R>`, true},
		{"the secret as an end tag", `<R></` + secret + `>`, true},
		{"the secret as the encoding", `<?xml version="1.0" encoding="` + secret + `"?><R/>`, false},
		{"the secret as the version", `<?xml version="` + secret + `"?><R/>`, false},
		{"the secret as a second root element", `<R/><` + secret + `/>`, false},
		{"the secret as a character reference", `<R>&#` + secret + `;</R>`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := XMLToJSON([]byte(tt.body), XMLOptions{})
			if err == nil {
				t.Fatal("XMLToJSON accepted the document")
			}
			if strings.Contains(err.Error(), secret[:8]) {
				t.Errorf("the error quotes the answer: %v", err)
			}
			if tt.wantLine && !strings.Contains(err.Error(), "(line ") {
				t.Errorf("error = %v, want the line of the syntax error", err)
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
		{"S3 error", ErrorConfig{MessagePath: testS3MessagePath, CodePath: testS3CodePath}, true, testS3Error,
			"The specified key does not exist.", "NoSuchKey"},
		{"IAM error", ErrorConfig{MessagePath: "$.ErrorResponse.Error.Message", CodePath: "$.ErrorResponse.Error.Code"}, true, testIAMError,
			"The user with name example-user-3 cannot be found.", "NoSuchEntity"},
		{"an answer that is not XML is read as before", ErrorConfig{MessagePath: testJSONPathMessage}, true, `{"message": "from JSON"}`,
			"from JSON", ""},
		{"a proxy page that is neither is the message", ErrorConfig{MessagePath: testS3MessagePath}, true, `<html><body>Bad Gateway<br></body></html>`,
			`<html><body>Bad Gateway<br></body></html>`, ""},
		{"without ReadXML the XML answer is the message", ErrorConfig{MessagePath: testS3MessagePath, CodePath: testS3CodePath}, false, testS3Error,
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

// A session token that an XML error answer quotes in a form the search of
// the answer as sent cannot see, but the conversion decodes, is redacted in
// the converted answer, which then replaces the answer.
func TestRestAuth_RedactEchoedCredentialsXML(t *testing.T) {
	req := sigV4TokenRequest(t, sigV4Store{svAccessKeyName: svDocsAccessKey, svSecretKeyName: svDocsSecretKey, svTokenName: sigV4TestToken})
	auth := NewRestAuth(sigV4AuthConfig(), svBucketHost, sigV4Store{}, slog.Default())
	answer := func(quoted string) string {
		return `<?xml version="1.0" encoding="UTF-8"?><Error><Code>InvalidToken</Code><Message>The token ` +
			quoted + ` is malformed.</Message></Error>`
	}
	plus, slash := strings.Index(sigV4TestToken, "+"), strings.Index(sigV4TestToken, "/")
	tests := []struct {
		name, quoted string
	}{
		{"a letter as a character reference", "&#" + strconv.Itoa(int(sigV4TestToken[0])) + ";" + sigV4TestToken[1:]},
		{"split by a CDATA section", sigV4TestToken[:plus] + "<![CDATA[" + sigV4TestToken[plus:slash] + "]]>" + sigV4TestToken[slash:]},
		{"split by a comment", sigV4TestToken[:slash] + "<!-- -->" + sigV4TestToken[slash:]},
		{"split by a child element", sigV4TestToken[:slash] + "<b/>" + sigV4TestToken[slash:]},
		{"split by a processing instruction", sigV4TestToken[:slash] + "<?x?>" + sigV4TestToken[slash:]},
	}
	resp := &http.Response{StatusCode: http.StatusForbidden, Request: req}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := []byte(answer(tt.quoted))
			// The search of the answer as sent does not find it ...
			if got := auth.RedactEchoedCredentials(resp, body); string(got) != string(body) {
				t.Fatalf("the plain search changed the answer, the case tests nothing: %s", got)
			}
			// ... the conversion would decode it ...
			converted, err := XMLToJSON(body, XMLOptions{})
			if err != nil || !strings.Contains(string(converted), sigV4TestToken) {
				t.Fatalf("the converted answer does not hold the token, the case tests nothing: %s (%v)", converted, err)
			}
			// ... and the XML search redacts it there.
			got, replaced, convErr := auth.RedactEchoedCredentialsXML(resp, body, XMLOptions{})
			if strings.Contains(string(got), "trial12345") {
				t.Errorf("token left in %s", got)
			}
			if !replaced || convErr != nil {
				t.Errorf("replaced = %v, err = %v; want the converted form and no error", replaced, convErr)
			}
			m := NewErrorMapper(ErrorConfig{MessagePath: testS3MessagePath, CodePath: testS3CodePath}).ReadXML(XMLOptions{})
			err, _ = m.CheckResponse(resp.StatusCode, got)
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("CheckResponse = %v", err)
			}
			if apiErr.ProviderCode != "InvalidToken" || !strings.Contains(apiErr.Message, "The token "+RedactedPlaceholder+" is malformed.") {
				t.Errorf("message %q, provider code %q", apiErr.Message, apiErr.ProviderCode)
			}
		})
	}

	// A token the plain search finds leaves the answer XML.
	body := []byte(answer(sigV4TestToken))
	plain, replaced, convErr := auth.RedactEchoedCredentialsXML(resp, body, XMLOptions{})
	if got := string(plain); strings.Contains(got, "trial12345") || !strings.HasPrefix(got, "<?xml") ||
		!strings.Contains(got, RedactedPlaceholder) || replaced || convErr != nil {
		t.Errorf("plain token: got %s (replaced %v, err %v)", got, replaced, convErr)
	}
	// An answer cut short cannot be converted: it comes back as the search
	// of the answer as sent leaves it, with the error that tells the caller
	// a token hidden in it cannot have been found.
	hidden := []byte(answer(tests[0].quoted))
	cut := hidden[:len(hidden)-len("</Error>")]
	got, replaced, convErr := auth.RedactEchoedCredentialsXML(resp, cut, XMLOptions{})
	if string(got) != string(cut) || replaced || convErr == nil {
		t.Errorf("cut answer: got %s (replaced %v, err %v), want it unchanged with an error", got, replaced, convErr)
	}
	// A successful answer is not converted for the search (the result made
	// of it is searched), and the answer to a request without credentials is
	// not searched, whole or cut: so there is no error either.
	ok := &http.Response{StatusCode: http.StatusOK, Request: req}
	plainReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, svBucketHost+"/", nil)
	plainResp := &http.Response{StatusCode: http.StatusForbidden, Request: plainReq}
	unsearched := []struct {
		name string
		auth *RestAuth
		resp *http.Response
		body []byte
	}{
		{"a 200 answer", auth, ok, hidden},
		{"a cut 200 answer", auth, ok, cut},
		{"no credentials", auth, plainResp, hidden},
		{"no credentials, cut", auth, plainResp, cut},
	}
	for _, tt := range unsearched {
		got, replaced, convErr := tt.auth.RedactEchoedCredentialsXML(tt.resp, tt.body, XMLOptions{})
		if string(got) != string(tt.body) || replaced || convErr != nil {
			t.Errorf("%s: got %s (replaced %v, err %v), want it unchanged without an error", tt.name, got, replaced, convErr)
		}
	}
}

func TestRedactXMLResult(t *testing.T) {
	const (
		oneMember  = `{"R": {"Users": {"member": {"Name": "a", "Password": "p1"}}}}`
		twoMembers = `{"R": {"Users": {"member": [{"Name": "a", "Password": "p1"}, {"Name": "b", "Password": "p2"}]}}}`
		redacted   = `"[REDACTED]"`
		// What result_path $.R.Users.member leaves of oneMember and twoMembers.
		oneSelected  = `{"Name": "a", "Password": "p1"}`
		twoSelected  = `[{"Name": "a", "Password": "p1"}, {"Name": "b", "Password": "p2"}]`
		oneRedacted  = `{"Name": "a", "Password": ` + redacted + `}`
		twoRedacted  = `[{"Name": "a", "Password": ` + redacted + `}, {"Name": "b", "Password": ` + redacted + `}]`
		twoWrappers  = `{"R": {"Users": [{"member": {"Name": "a", "Password": "p1"}}, {"member": {"Name": "b", "Password": "p2"}}]}}`
		wrappersDone = `{"R": {"Users": [{"member": {"Name": "a", "Password": ` + redacted + `}}, {"member": {"Name": "b", "Password": ` + redacted + `}}]}}`
		oneDone      = `{"R": {"Users": {"member": ` + oneRedacted + `}}}`
		twoDone      = `{"R": {"Users": {"member": ` + twoRedacted + `}}}`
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
		// A selector without a name before it, as a path after result_path
		// or transform starts, or as .* after a name.
		{"$[*] on an element that occurs once", oneSelected, testRedactAnyPassword, oneRedacted},
		{"$[*] on an element that repeats", twoSelected, testRedactAnyPassword, twoRedacted},
		{"$[0] on an element that occurs once", oneSelected, "$[0].Password", oneRedacted},
		{"$[-1] on an element that occurs once", oneSelected, "$[-1].Password", oneRedacted},
		{"$[1] on an element that occurs once matches nothing", oneSelected, "$[1].Password", oneSelected},
		{".* after an element that occurs once", oneMember, testRedactMemberStar, oneDone},
		{".* after an element that repeats", twoMembers, testRedactMemberStar, twoDone},
		{".* on the parent of an element that occurs once", oneMember, "$.R.Users.*.Password", oneDone},
		{".* on a parent that repeats", twoWrappers, "$.R.Users.*.Password", wrappersDone},
		{"[*] on a parent that repeats", twoWrappers, "$.R.Users[*].Password", wrappersDone},
		{".* alone on an element that occurs once", oneMember, "$.R.Users.member.*", `{"R": {"Users": {"member": ` + redacted + `}}}`},
		// #text, whether the element carries attributes or not.
		{"#text of an element without attributes", testPlainText, testRedactTextPath, `{"R": {"Secret": ` + redacted + `}}`},
		{"#text of an element with attributes", `{"R": {"Secret": {"@enc": "b64", "#text": "s"}}}`, testRedactTextPath,
			`{"R": {"Secret": {"@enc": "b64", "#text": ` + redacted + `}}}`},
		{"#text of an element that repeats", `{"R": {"Secret": ["s", {"@enc": "b64", "#text": "t"}]}}`, testRedactTextPath,
			`{"R": {"Secret": [` + redacted + `, {"@enc": "b64", "#text": ` + redacted + `}]}}`},
		// Names with dots, written as several name steps.
		{"a name with a dot", testDottedMember, testRedactDottedPath, `{"R": {"Secret.Key": ` + redacted + `, "Other": "x"}}`},
		{"a name with a dot and the nested elements it also reads as",
			`{"R": {"Secret": {"Key": "s"}, "Secret.Key": "t"}}`, testRedactDottedPath,
			`{"R": {"Secret": {"Key": ` + redacted + `}, "Secret.Key": ` + redacted + `}}`},
		{"a name with two dots and a wildcard", `{"R": {"Secret.Key.V2": ["s", "t"]}}`, "$.R.Secret.Key.V2[*]",
			`{"R": {"Secret.Key.V2": [` + redacted + `, ` + redacted + `]}}`},
		{"a name with a dot before an index", `{"R": {"a.b": [{"c": "s"}, {"c": "t"}]}}`, "$.R.a.b[0].c",
			`{"R": {"a.b": [{"c": ` + redacted + `}, {"c": "t"}]}}`},
		{"a name with a dot in an element that repeats", `{"R": {"Item": [{"Secret.Key": "s"}, {"Secret.Key": "t"}]}}`,
			"$.R.Item.Secret.Key", `{"R": {"Item": [{"Secret.Key": ` + redacted + `}, {"Secret.Key": ` + redacted + `}]}}`},
		{"an attribute name with a dot", `{"R": {"@enc.alg": "s", "#text": "v"}}`, "$.R.@enc.alg",
			`{"R": {"@enc.alg": ` + redacted + `, "#text": "v"}}`},
		{"a dot only within the steps after a wildcard", `{"R": {"Item": {"Secret.Key": "s"}}}`, "$.R.*.Secret.Key",
			`{"R": {"Item": {"Secret.Key": ` + redacted + `}}}`},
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

	// RedactResult keeps the JSON reading: a name does not reach into an
	// array, a selector without a name does not make a list of one, and a
	// dot always separates two steps.
	for _, c := range []struct{ body, path string }{
		{twoMembers, testRedactMemberField},
		{oneSelected, testRedactAnyPassword},
		{oneSelected, "$[0].Password"},
		{oneMember, testRedactMemberStar},
		{testPlainText, testRedactTextPath},
		{testDottedMember, testRedactDottedPath},
	} {
		got, err := RedactResult([]byte(c.body), []string{c.path})
		if err != nil {
			t.Fatal(err)
		}
		assertJSONEqual(t, got, c.body)
	}
}

// TestRedactXMLResult_SameForEveryCount converts documents in which every
// element on the way to a secret occurs one to three times, with and
// without xml_arrays and attributes, and checks for each documented form
// of a redact path that no secret is left: a path matches however often an
// element occurs. The paths after result_path run on what ExtractXMLResult
// leaves, in the order of the response pipeline; every result_path reaches
// something in every document. A transform runs between them where it
// iterates only elements listed in xml_arrays, as documented.
func TestRedactXMLResult_SameForEveryCount(t *testing.T) {
	const marker = "SECRET-"
	type pathSet struct {
		resultPath string
		paths      []string
		keepsIDs   bool // the Id elements are not selected and must stay
	}
	type transformSet struct {
		resultPath, transform string
		needs                 []string // the elements it iterates, which xml_arrays must list
		paths                 []string
	}
	sets := []pathSet{
		{"", []string{"$.R.Group.Key.Secret"}, true},
		{"", []string{"$.R.Group[*].Key[*].Secret"}, true},
		{"", []string{"$.R.Group.Key[*].Secret"}, true},
		{"", []string{"$.R.Group[0].Key.Secret", "$.R.Group[1].Key.Secret", "$.R.Group[2].Key.Secret"}, true},
		{"", []string{"$.R.Group.Key[0].Secret", "$.R.Group.Key[1].Secret", "$.R.Group.Key[2].Secret"}, true},
		{"", []string{"$.R.Group.Key.Secret[*]"}, true},
		{"", []string{"$.R.Group.Key.Secret.#text"}, true},
		{"", []string{"$.R.Group.Key.*.Secret"}, true},
		{"", []string{"$.R.Group.*.Secret"}, true},
		{"", []string{"$.R.*.Key.Secret"}, true},
		{"", []string{"$.*.Group.Key.Secret"}, true},
		{"", []string{"$[*].Group.Key.Secret"}, true},
		{"", []string{"$.R.Group.Key.*"}, false},
		{testGroupPath, []string{"$.Key.Secret"}, true},
		{testGroupPath, []string{"$[*].Key.Secret"}, true},
		{testGroupPath, []string{"$[0].Key.Secret", "$[1].Key.Secret", "$[2].Key.Secret"}, true},
		{testGroupPath, []string{testRedactStarSecret}, true},
		{testGroupPath, []string{"$[*].Key[*].Secret"}, true},
		{testGroupPath, []string{"$[*].*"}, false},
		{testKeyPath, []string{testRedactSecret}, true},
		{testKeyPath, []string{"$[*].Secret"}, true},
		{testKeyPath, []string{"$[0].Secret", "$[1].Secret", "$[2].Secret"}, true},
		{testKeyPath, []string{testRedactStarSecret}, true},
		{testKeyPath, []string{"$[*].Secret.#text"}, true},
		{testKeyPath, []string{testRedactAll}, false},
		// Wildcards and indexes in result_path select whole elements.
		{testKeyAllPath, []string{testRedactAnySecret}, true},
		{"$.R.Group.Key.*", []string{testRedactAnySecret}, true},
		{testKeyAllPath, []string{testRedactSecret}, true},
		{"$.R.Group[*].Key[*]", []string{testRedactStarSecret}, true},
		{"$.R.Group[*]", []string{"$[*].Key.Secret"}, true},
		{"$.R.Group.*", []string{"$.Key[*].Secret"}, true},
		{"$.R.Group[0].Key", []string{testRedactAnySecret}, true},
		{"$.R.Group.Key[-1]", []string{testRedactSecret}, true},
		{"$.R.Group.Key.Secret", []string{testRedactAll}, true},
		{"$.R.Group.Key.Secret[*]", []string{"$[0]", "$[-1]", testRedactAll}, true},
	}
	iterated := []string{"Group", "Key"}
	transformSets := []transformSet{
		{"", "[.R.Group[].Key[]]", iterated, []string{testRedactAnySecret}},
		{"", ".R.Group | map(.Key[])", iterated, []string{testRedactSecret}},
		{"", ".R.Group[].Key[]", iterated, []string{testRedactAnySecret}},
		{testGroupPath, "map(.Key | map(.))", iterated, []string{testRedactAnySecret}},
		{testKeyPath, ".", nil, []string{testRedactAnySecret}},
	}
	arrayChoices := [][]string{nil, {"Key"}, slices.Concat(iterated, []string{"Secret"})}
	check := func(name string, body []byte, paths []string, keepsIDs bool) {
		t.Helper()
		got, err := RedactXMLResult(body, paths)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(string(got), marker) {
			t.Errorf("%s: a secret is left: %s", name, got)
		}
		if keepsIDs && strings.Count(string(got), "ID-") != strings.Count(string(body), "ID-") {
			t.Errorf("%s: an Id was redacted too: %s", name, got)
		}
	}
	for groups := 1; groups <= 3; groups++ {
		for keys := 1; keys <= 3; keys++ {
			for secrets := 1; secrets <= 2; secrets++ {
				for _, attr := range []bool{false, true} {
					doc := countDocument(groups, keys, secrets, attr, marker)
					for _, arrays := range arrayChoices {
						converted, err := XMLToJSON([]byte(doc), XMLOptions{Arrays: arrays})
						if err != nil {
							t.Fatalf("convert: %v\n%s", err, doc)
						}
						docName := fmt.Sprintf("groups=%d keys=%d secrets=%d attributes=%v xml_arrays=%v", groups, keys, secrets, attr, arrays)
						for _, set := range sets {
							name := fmt.Sprintf("%s result_path=%q redact=%v", docName, set.resultPath, set.paths)
							body, err := ExtractXMLResult(converted, set.resultPath)
							if err != nil {
								t.Errorf("%s: %v", name, err)
								continue
							}
							check(name, body, set.paths, set.keepsIDs)
						}
						for _, set := range transformSets {
							if !containsAll(arrays, set.needs) {
								continue
							}
							name := fmt.Sprintf("%s result_path=%q transform=%q redact=%v", docName, set.resultPath, set.transform, set.paths)
							body, err := ExtractXMLResult(converted, set.resultPath)
							if err == nil {
								body, err = ApplyTransform(body, set.transform)
							}
							if err != nil {
								t.Errorf("%s: %v", name, err)
								continue
							}
							check(name, body, set.paths, true)
						}
					}
				}
			}
		}
	}
}

// containsAll reports whether list has every name of names.
func containsAll(list, names []string) bool {
	for _, name := range names {
		if !slices.Contains(list, name) {
			return false
		}
	}
	return true
}

// ExtractXMLResult selects whole elements with a wildcard or index, maps a
// name over an element that repeats, and otherwise extracts as
// ExtractResult does.
func TestExtractXMLResult(t *testing.T) {
	const groups = `{"R": {"Group": [{"Key": {"Id": "a"}}, {"Key": [{"Id": "b"}, {"Id": "c"}]}]}}`
	tests := []struct {
		name, body, path, want string
		wantErr                bool
	}{
		{"[*] on an element that occurs once", testOneKey, testKeyListAll, `[` + testOneKeyObject + `]`, false},
		{"[*] on an element that repeats", testTwoKeys, testKeyListAll, `[{"Id": "a", "Secret": "s1"}, {"Id": "b", "Secret": "s2"}]`, false},
		{".* on an element that occurs once", testOneKey, "$.R.Keys.Key.*", `[` + testOneKeyObject + `]`, false},
		{".* on a plain string", `{"R": {"Name": "n"}}`, "$.R.Name.*", `["n"]`, false},
		{"[0] on an element that occurs once", testOneKey, "$.R.Keys.Key[0]", testOneKeyObject, false},
		{"[-1] on an element that repeats", testTwoKeys, "$.R.Keys.Key[-1]", `{"Id": "b", "Secret": "s2"}`, false},
		{"[1] on an element that occurs once", testOneKey, "$.R.Keys.Key[1]", "", true},
		{"a name past an element that occurs once", testOneKey, "$.R.Keys.Key.Id", `"a"`, false},
		{"a name past an element that repeats", testTwoKeys, "$.R.Keys.Key.Id", `["a", "b"]`, false},
		{"a name past a parent that repeats", groups, "$.R.Group.Key", `[{"Id": "a"}, [{"Id": "b"}, {"Id": "c"}]]`, false},
		{"[*] past a parent that repeats", groups, testKeyAllPath, `[{"Id": "a"}, {"Id": "b"}, {"Id": "c"}]`, false},
		{"#text of a plain string", testPlainText, "$.R.Secret.#text", `"s"`, false},
		{"a path ending on an element that repeats", testTwoKeys, testKeyListPath, `[{"Id": "a", "Secret": "s1"}, {"Id": "b", "Secret": "s2"}]`, false},
		{"a path without a wildcard that reaches nothing", testOneKey, "$.R.Keys.Lock", "", true},
		{"a wildcard that reaches nothing", testOneKey, "$.R.Locks[*]", `[]`, false},
		{"the whole answer", testOneKey, "$", testOneKey, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ExtractXMLResult([]byte(tt.body), tt.path)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("want an error, got %s", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			assertJSONEqual(t, got, tt.want)
		})
	}

	var exprErr *ExpressionError
	if _, err := ExtractXMLResult([]byte(testOneKey), "$.R..Key"); !errors.As(err, &exprErr) {
		t.Errorf("a path that cannot be parsed: got %v, want an ExpressionError", err)
	}
	// ExtractResult keeps the JSON reading: a wildcard selects the members
	// of an object.
	got, err := ExtractResult([]byte(testOneKey), testKeyListAll)
	if err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, got, `["a", "s1"]`)
}

// The probe of an element with a dot in its name: the redact path that
// names it with its dot replaces it.
func TestRedactXMLResult_DottedName(t *testing.T) {
	converted, err := XMLToJSON([]byte(`<R><Secret.Key>TOPSECRET</Secret.Key><Other a.b="TOPSECRET">x</Other></R>`), XMLOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := RedactXMLResult(converted, []string{testRedactDottedPath, "$.R.Other.@a.b"})
	if err != nil {
		t.Fatal(err)
	}
	assertJSONEqual(t, got, `{"R": {"Secret.Key": "[REDACTED]", "Other": {"@a.b": "[REDACTED]", "#text": "x"}}}`)
}

// countDocument returns <R> with groups <Group> elements of keys <Key>
// elements each, each Key with an <Id> and secrets <Secret> elements whose
// text starts with marker, with an attribute when attr is set.
func countDocument(groups, keys, secrets int, attr bool, marker string) string {
	var b strings.Builder
	b.WriteString("<R>")
	for g := 0; g < groups; g++ {
		fmt.Fprintf(&b, "<Group><Name>group-%d</Name>", g)
		for k := 0; k < keys; k++ {
			fmt.Fprintf(&b, "<Key><Id>ID-%d-%d</Id>", g, k)
			for s := 0; s < secrets; s++ {
				if attr {
					b.WriteString(`<Secret enc="plain">`)
				} else {
					b.WriteString("<Secret>")
				}
				fmt.Fprintf(&b, "%s%d-%d-%d</Secret>", marker, g, k, s)
			}
			b.WriteString("</Key>")
		}
		b.WriteString("</Group>")
	}
	b.WriteString("</R>")
	return b.String()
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

package ldap

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSuccessfulDNParsing(t *testing.T) {
	testcases := map[string]DN{
		"": {[]*RelativeDN{}},
		"cn=Jim\\2C \\22Hasse Hö\\22 Hansson!,dc=dummy,dc=com": {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "Jim, \"Hasse Hö\" Hansson!"}}},
			{[]*AttributeTypeAndValue{{"dc", "dummy"}}},
			{[]*AttributeTypeAndValue{{"dc", "com"}}},
		}},
		"UID=jsmith,DC=example,DC=net": {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"UID", "jsmith"}}},
			{[]*AttributeTypeAndValue{{"DC", "example"}}},
			{[]*AttributeTypeAndValue{{"DC", "net"}}},
		}},
		"OU=Sales+CN=J. Smith,DC=example,DC=net": {[]*RelativeDN{
			{[]*AttributeTypeAndValue{
				{"OU", "Sales"},
				{"CN", "J. Smith"},
			}},
			{[]*AttributeTypeAndValue{{"DC", "example"}}},
			{[]*AttributeTypeAndValue{{"DC", "net"}}},
		}},
		"1.3.6.1.4.1.1466.0=#04024869": {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"1.3.6.1.4.1.1466.0", "Hi"}}},
		}},
		"1.3.6.1.4.1.1466.0=#04024869,DC=net": {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"1.3.6.1.4.1.1466.0", "Hi"}}},
			{[]*AttributeTypeAndValue{{"DC", "net"}}},
		}},
		"CN=Lu\\C4\\8Di\\C4\\87": {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"CN", "Lučić"}}},
		}},
		"  CN  =  Lu\\C4\\8Di\\C4\\87  ": {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"CN", "Lučić"}}},
		}},
		`   A   =   1   ,   B   =   2   `: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"A", "1"}}},
			{[]*AttributeTypeAndValue{{"B", "2"}}},
		}},
		`   A   =   1   +   B   =   2   `: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{
				{"A", "1"},
				{"B", "2"},
			}},
		}},
		`   \ \ A\ \    =   \ \ 1\ \    ,   \ \ B\ \    =   \ \ 2\ \    `: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"  A  ", "  1  "}}},
			{[]*AttributeTypeAndValue{{"  B  ", "  2  "}}},
		}},
		`   \ \ A\ \    =   \ \ 1\ \    +   \ \ B\ \    =   \ \ 2\ \    `: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{
				{"  A  ", "  1  "},
				{"  B  ", "  2  "},
			}},
		}},
		"A = 88  \t": {[]*RelativeDN{
			{[]*AttributeTypeAndValue{
				{"A", "88  \t"},
			}},
		}},
		"A = 88  \n": {[]*RelativeDN{
			{[]*AttributeTypeAndValue{
				{"A", "88  \n"},
			}},
		}},
		`cn=john.doe;dc=example,dc=net`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "john.doe"}}},
			{[]*AttributeTypeAndValue{{"dc", "example"}}},
			{[]*AttributeTypeAndValue{{"dc", "net"}}},
		}},
		`cn=⭐;dc=❤️=\==,dc=❤️\\`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "⭐"}}},
			{[]*AttributeTypeAndValue{{"dc", "❤️==="}}},
			{[]*AttributeTypeAndValue{{"dc", "❤️\\"}}},
		}},

		// Escaped `;` should not be treated as RDN
		`cn=john.doe\;weird name,dc=example,dc=net`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "john.doe;weird name"}}},
			{[]*AttributeTypeAndValue{{"dc", "example"}}},
			{[]*AttributeTypeAndValue{{"dc", "net"}}},
		}},
		`cn=ZXhhbXBsZVRleHQ=,dc=dummy,dc=com`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "ZXhhbXBsZVRleHQ="}}},
			{[]*AttributeTypeAndValue{{"dc", "dummy"}}},
			{[]*AttributeTypeAndValue{{"dc", "com"}}},
		}},
		`1.3.6.1.4.1.1466.0=test`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"1.3.6.1.4.1.1466.0", "test"}}},
		}},
		`1=#04024869`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"1", "Hi"}}},
		}},
		`CN=James \"Jim\" Smith\, III,DC=example,DC=net`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"CN", "James \"Jim\" Smith, III"}}},
			{[]*AttributeTypeAndValue{{"DC", "example"}}},
			{[]*AttributeTypeAndValue{{"DC", "net"}}},
		}},
		`CN=Before\0dAfter,DC=example,DC=net`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"CN", "Before\x0dAfter"}}},
			{[]*AttributeTypeAndValue{{"DC", "example"}}},
			{[]*AttributeTypeAndValue{{"DC", "net"}}},
		}},
		`cn=foo-lon\e2\9d\a4\ef\b8\8f\,g.com,OU=Foo===Long;ou=Ba # rq,ou=Baz,o=C\; orp.+c=US`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "foo-lon❤️,g.com"}}},
			{[]*AttributeTypeAndValue{{"OU", "Foo===Long"}}},
			{[]*AttributeTypeAndValue{{"ou", "Ba # rq"}}},
			{[]*AttributeTypeAndValue{{"ou", "Baz"}}},
			{[]*AttributeTypeAndValue{{"o", "C; orp."}, {"c", "US"}}},
		}},

		// RFC 4514 section 2.4: characters that require escaping in an AttributeValue.
		// Each character is exercised with both the backslash-escape form (e.g. "\,")
		// and the hex-escape form (e.g. "\2C"), except for the NULL character (U+0000)
		// which only has the hex form.

		// U+0020 (SPACE) — only requires escaping at the beginning or end of a value.
		`cn=\ John Doe`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", " John Doe"}}},
		}},
		`cn=John Doe\ `: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "John Doe "}}},
		}},
		`cn=\20John Doe`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", " John Doe"}}},
		}},
		`cn=John Doe\20`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "John Doe "}}},
		}},

		// U+0022 (QUOTATION MARK)
		`cn=John \"Doe\"`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", `John "Doe"`}}},
		}},
		`cn=John \22Doe\22`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", `John "Doe"`}}},
		}},

		// U+002B (PLUS SIGN)
		`cn=John\+Doe`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "John+Doe"}}},
		}},
		`cn=John\2BDoe`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "John+Doe"}}},
		}},

		// U+002C (COMMA)
		`cn=Doe\, John`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "Doe, John"}}},
		}},
		`cn=Doe\2C John`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "Doe, John"}}},
		}},

		// U+003B (SEMICOLON)
		`cn=John\;Doe`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "John;Doe"}}},
		}},
		`cn=John\3BDoe`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "John;Doe"}}},
		}},

		// U+003C (LESS-THAN SIGN)
		`cn=John\<Doe`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "John<Doe"}}},
		}},
		`cn=John\3CDoe`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "John<Doe"}}},
		}},

		// U+003E (GREATER-THAN SIGN)
		`cn=John\>Doe`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "John>Doe"}}},
		}},
		`cn=John\3EDoe`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "John>Doe"}}},
		}},

		// U+005C (REVERSE SOLIDUS / BACKSLASH)
		`cn=John\\Doe`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", `John\Doe`}}},
		}},
		`cn=John\5CDoe`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", `John\Doe`}}},
		}},

		// U+0000 (NULL) — RFC 4514 only allows the hex-escape form.
		`cn=John\00Doe`: {[]*RelativeDN{
			{[]*AttributeTypeAndValue{{"cn", "John\x00Doe"}}},
		}},
	}

	for test, answer := range testcases {
		dn, err := ParseDN(test)
		if err != nil {
			t.Errorf("ParseDN failed for DN test '%s': %s", test, err)
			continue
		}
		if !reflect.DeepEqual(dn, &answer) {
			t.Errorf("Parsed DN '%s' is not equal to the expected structure", test)
			t.Logf("Expected:")
			for _, rdn := range answer.RDNs {
				for _, attribute := range rdn.Attributes {
					t.Logf("	#%v\n", attribute)
				}
			}
			t.Logf("Actual:")
			for _, rdn := range dn.RDNs {
				for _, attribute := range rdn.Attributes {
					t.Logf("	#%v\n", attribute)
				}
			}
		}
	}
}

func TestErrorDNParsing(t *testing.T) {
	testcases := map[string]string{
		"*":                         "DN ended with incomplete type, value pair",
		"cn=Jim\\0Test":             "failed to decode escaped character: encoding/hex: invalid byte: U+0054 'T'",
		"cn=Jim\\0":                 "failed to decode escaped character: encoding/hex: invalid byte: 0",
		"DC=example,=net":           "DN ended with incomplete type, value pair",
		"=DC=example":               "DN ended with incomplete type, value pair",
		"DC=example,=DC=net":        "DN ended with incomplete type, value pair",
		"cn=a+=cn=b":                "DN ended with incomplete type, value pair",
		"=cn=admin,dc=net":          "incomplete type, value pair",
		"1=#0402486":                "failed to decode BER encoding: encoding/hex: odd length hex string",
		"1=#0402486900":             "failed to decode BER encoding: trailing bytes after value",
		"1=#04024869ffff,DC=net":    "failed to decode BER encoding: trailing bytes after value",
		"test,DC=example,DC=com":    "incomplete type, value pair",
		"=test,DC=example,DC=com":   "incomplete type, value pair",
		"1.3.6.1.4.1.1466.0=test+":  "DN ended with incomplete type, value pair",
		`1.3.6.1.4.1.1466.0=test;`:  "DN ended with incomplete type, value pair",
		"1.3.6.1.4.1.1466.0=test+,": "incomplete type, value pair",
		"DF=#6666666666665006838820013100000746939546349182108463491821809FBFFFFFFFFF": "failed to decode BER encoding: unexpected EOF",

		// RFC 4514 section 2.4: each of the following characters must be
		// escaped when they appear in an AttributeValue. The cases below place
		// the character in a position the spec disallows and expect a parse
		// error. Some tests may currently fail because the parser does not yet
		// reject every form of unescaped special character.

		// U+0020 (SPACE) — leading/trailing space in a value must be escaped.
		// however, the blow is ignored and trimmed for compatibility.
		// ` cn=John,dc=com` => 'cn=John,dc=com'
		// `cn=John ,dc=com` => 'cn=John,dc=com'

		// U+0022 (QUOTATION MARK)
		`cn=John "Doe",dc=com`: "got unescaped character: '\"'",

		// U+002B (PLUS SIGN) — unescaped '+' acts as an RDN attribute separator.
		"cn=John+": "DN ended with incomplete type, value pair",

		// U+002C (COMMA) — unescaped ',' acts as an RDN separator.
		"cn=John,": "DN ended with incomplete type, value pair",

		// U+003B (SEMICOLON) — unescaped ';' acts as an RDN separator.
		"cn=John;": "DN ended with incomplete type, value pair",

		// U+003C (LESS-THAN SIGN)
		"cn=John<Doe,dc=com": "got unescaped character: '<'",

		// U+003E (GREATER-THAN SIGN)
		"cn=John>Doe,dc=com": "got unescaped character: '>'",

		// U+005C (REVERSE SOLIDUS) — a lone trailing backslash is a corrupted escape.
		`cn=John\`: `got corrupted escaped character: 'John\'`,

		// U+0000 (NULL)
		"cn=John\x00Doe,dc=com": "got unescaped NULL character",

		// RFC 4514 section 3: an unescaped octet has to be part of a valid UTF-8
		// sequence; arbitrary octets use the \XX hex form instead.
		"cn=John\xffDoe,dc=com": "got invalid UTF-8 sequence",
	}

	for test, answer := range testcases {
		dn, err := ParseDN(test)
		if err == nil {
			t.Errorf("Expected '%s' to fail parsing but succeeded as '%s'\n", test, dn.String())
		} else if err.Error() != answer {
			t.Errorf("Unexpected error on: '%s':\nExpected:	%s\nGot:		%s\n", test, answer, err.Error())
		}
	}
}

func TestDNEqual(t *testing.T) {
	testcases := []struct {
		A     string
		B     string
		Equal bool
	}{
		// Exact match
		{"", "", true},
		{"o=A", "o=A", true},
		{"o=A", "o=B", false},

		{"o=A,o=B", "o=A,o=B", true},
		{"o=A,o=B", "o=A,o=C", false},

		{"o=A+o=B", "o=A+o=B", true},
		{"o=A+o=B", "o=A+o=C", false},

		// Case mismatch in type is ignored
		{"o=A", "O=A", true},
		{"o=A,o=B", "o=A,O=B", true},
		{"o=A+o=B", "o=A+O=B", true},

		// Case mismatch in value is significant
		{"o=a", "O=A", false},
		{"o=a,o=B", "o=A,O=B", false},
		{"o=a+o=B", "o=A+O=B", false},

		// An octet in the type that is not valid UTF-8 only matches itself
		{`\ff=a`, `\FF=a`, true},
		{`\ff=a`, `\fe=a`, false},

		// Multi-valued RDN order mismatch is ignored
		{"o=A+o=B", "O=B+o=A", true},
		// Number of RDN attributes is significant
		{"o=A+o=B", "O=B+o=A+O=B", false},

		// Missing values are significant
		{"o=A+o=B", "O=B+o=A+O=C", false}, // missing values matter
		{"o=A+o=B+o=C", "O=B+o=A", false}, // missing values matter

		// Repeated attribute value multiplicity is significant
		{"o=A+o=A+o=B", "o=A+o=B+o=B", false}, // same values, different counts
		{"o=A+o=A+o=B", "o=A+o=A+o=B", true},  // identical repeats still match

		// Whitespace tests
		// Matching
		{
			"cn=John Doe, ou=People, dc=sun.com",
			"cn=John Doe, ou=People, dc=sun.com",
			true,
		},
		// Difference in leading/trailing chars is ignored
		{
			"cn=\\ John\\20Doe, ou=People, dc=sun.com",
			"cn= \\ John Doe,ou=People,dc=sun.com",
			true,
		},
		// Difference in values is significant
		{
			"cn=John Doe, ou=People, dc=sun.com",
			"cn=John  Doe, ou=People, dc=sun.com",
			false,
		},
		// Test parsing of `;` for separating RDNs
		{"cn=john;dc=example,dc=com", "cn=john,dc=example,dc=com", true}, // missing values matter
	}

	for i, tc := range testcases {
		a, err := ParseDN(tc.A)
		if err != nil {
			t.Errorf("%d: %v", i, err)
			continue
		}
		b, err := ParseDN(tc.B)
		if err != nil {
			t.Errorf("%d: %v", i, err)
			continue
		}
		if expected, actual := tc.Equal, a.Equal(b); expected != actual {
			t.Errorf("%d: when comparing %q and %q expected %v, got %v", i, a, b, expected, actual)
			continue
		}
		if expected, actual := tc.Equal, b.Equal(a); expected != actual {
			t.Errorf("%d: when comparing %q and %q expected %v, got %v", i, a, b, expected, actual)
			continue
		}

		if expected, actual := a.Equal(b), a.String() == b.String(); expected != actual {
			t.Errorf("%d: when asserting string comparison of %q and %q expected equal %v, got %v", i, a, b, expected, actual)
			continue
		}
	}
}

func TestDNEqualFold(t *testing.T) {
	testcases := []struct {
		A     string
		B     string
		Equal bool
	}{
		// Match on case insensitive
		{"o=A", "o=a", true},
		{"o=A,o=b", "o=a,o=B", true},
		{"o=a+o=B", "o=A+o=b", true},
		{
			"cn=users,ou=example,dc=com",
			"cn=Users,ou=example,dc=com",
			true,
		},

		// Match on case insensitive and case mismatch in type
		{"o=A", "O=a", true},
		{"o=A,o=b", "o=a,O=B", true},
		{"o=a+o=B", "o=A+O=b", true},

		// Repeated attribute value multiplicity is significant
		{"o=A+o=a+o=B", "o=a+o=A+o=b", true},  // two folded a's and one b on both sides
		{"o=A+o=a+o=b", "o=a+o=b+o=B", false}, // {a:2,b:1} vs {a:1,b:2}

		// An octet that is not part of a valid UTF-8 sequence only matches itself
		{`o=\ff`, `o=\FF`, true},
		{`o=A\ff\c3\89`, `O=a\ff\c3\a9`, true},
		{`o=\ff`, `o=\fe`, false},
		{`o=\ff`, `o=\ef\bf\bd`, false},
		{`o=\ef`, `o=\ef\bf\bd`, false},
		{`o=\ff\ff`, `o=\ff`, false},
	}

	for i, tc := range testcases {
		a, err := ParseDN(tc.A)
		if err != nil {
			t.Errorf("%d: %v", i, err)
			continue
		}
		b, err := ParseDN(tc.B)
		if err != nil {
			t.Errorf("%d: %v", i, err)
			continue
		}
		if expected, actual := tc.Equal, a.EqualFold(b); expected != actual {
			t.Errorf("%d: when comparing '%s' and '%s' expected %v, got %v", i, tc.A, tc.B, expected, actual)
			continue
		}
		if expected, actual := tc.Equal, b.EqualFold(a); expected != actual {
			t.Errorf("%d: when comparing '%s' and '%s' expected %v, got %v", i, tc.A, tc.B, expected, actual)
			continue
		}
	}
}

func TestFoldStringInvalidUTF8(t *testing.T) {
	for in, want := range map[string]string{
		"A\xffB":   "a\xffb",
		"\xef":     "\xef",
		"A\uFFFDB": "a\uFFFDb",
	} {
		if got := foldString(in); got != want {
			t.Errorf("foldString(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDNAncestor(t *testing.T) {
	testcases := []struct {
		A        string
		B        string
		Ancestor bool
	}{
		// Exact match returns false
		{"", "", false},
		{"o=A", "o=A", false},
		{"o=A,o=B", "o=A,o=B", false},
		{"o=A+o=B", "o=A+o=B", false},

		// Mismatch
		{"ou=C,ou=B,o=A", "ou=E,ou=D,ou=B,o=A", false},

		// Descendant
		{"ou=C,ou=B,o=A", "ou=E,ou=C,ou=B,o=A", true},
	}

	for i, tc := range testcases {
		a, err := ParseDN(tc.A)
		if err != nil {
			t.Errorf("%d: %v", i, err)
			continue
		}
		b, err := ParseDN(tc.B)
		if err != nil {
			t.Errorf("%d: %v", i, err)
			continue
		}
		if expected, actual := tc.Ancestor, a.AncestorOf(b); expected != actual {
			t.Errorf("%d: when comparing '%s' and '%s' expected %v, got %v", i, tc.A, tc.B, expected, actual)
			continue
		}
	}
}

func BenchmarkParseSubject(b *testing.B) {
	for n := 0; n < b.N; n++ {
		_, err := ParseDN("DF=#6666666666665006838820013100000746939546349182108463491821809FBFFFFFFFFF")
		if err == nil {
			b.Fatal("expected error, but got none")
		}
	}
}

func BenchmarkParseDN(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ParseDN("uid=user00001,ou=people,dc=example,dc=org"); err != nil {
			b.Fatal(err)
		}
	}
}

func TestMustKeepOrderInRawDerBytes(t *testing.T) {
	subject := "cn=foo-long.com,ou=FooLong,ou=Barq,ou=Baz,ou=Dept.,o=Corp.,c=US"
	rdnSeq, err := ParseDN(subject)
	if err != nil {
		t.Fatal(err)
	}

	expectedRdnSeq := &DN{
		[]*RelativeDN{
			{[]*AttributeTypeAndValue{{Type: "cn", Value: "foo-long.com"}}},
			{[]*AttributeTypeAndValue{{Type: "ou", Value: "FooLong"}}},
			{[]*AttributeTypeAndValue{{Type: "ou", Value: "Barq"}}},
			{[]*AttributeTypeAndValue{{Type: "ou", Value: "Baz"}}},
			{[]*AttributeTypeAndValue{{Type: "ou", Value: "Dept."}}},
			{[]*AttributeTypeAndValue{{Type: "o", Value: "Corp."}}},
			{[]*AttributeTypeAndValue{{Type: "c", Value: "US"}}},
		},
	}

	assert.Equal(t, expectedRdnSeq, rdnSeq)
	assert.Equal(t, subject, rdnSeq.String())
}

func TestRoundTripLiteralSubject(t *testing.T) {
	rdnSequences := map[string]string{
		"cn=foo-long.com,ou=FooLong,ou=Barq,ou=Baz,ou=Dept.,o=Corp.,c=US":       "cn=foo-long.com,ou=FooLong,ou=Barq,ou=Baz,ou=Dept.,o=Corp.,c=US",
		"cn=foo-lon❤️\\,g.com,ou=Foo===Long,ou=Ba # rq,ou=Baz,o=C\\; orp.,c=US": "cn=foo-lon\\e2\\9d\\a4\\ef\\b8\\8f\\,g.com,ou=Foo===Long,ou=Ba # rq,ou=Baz,o=C\\; orp.,c=US",
		"cn=fo\\00o-long.com,ou=\x04FooLong":                                    "cn=fo\\00o-long.com,ou=\\04FooLong",
	}

	for subjIn, subjOut := range rdnSequences {
		t.Logf("Testing subject: %s", subjIn)

		newRDNSeq, err := ParseDN(subjIn)
		if err != nil {
			t.Fatal(err)
		}

		assert.Equal(t, subjOut, newRDNSeq.String())
	}
}

func TestDecodeString(t *testing.T) {
	successTestcases := map[string]string{
		"foo-long.com":      "foo-long.com",
		"foo-lon❤️\\,g.com": "foo-lon❤️,g.com",
		"fo\\00o-long.com":  "fo\x00o-long.com",
	}

	for encoded, decoded := range successTestcases {
		t.Logf("Testing encoded string: %s", encoded)
		decodedString, err := decodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}

		assert.Equal(t, decoded, decodedString)
	}

	errorTestcases := map[string]string{
		"fo\\":              "got corrupted escaped character: 'fo\\'",
		"fo\\0":             "failed to decode escaped character: encoding/hex: invalid byte: 0",
		"fo\\UU️o-long.com": "failed to decode escaped character: encoding/hex: invalid byte: U+0055 'U'",
		"fo\\0❤️o-long.com": "failed to decode escaped character: invalid byte: 0❤",
		"fo\x00o-long.com":  "got unescaped NULL character",
		"fo\xffo-long.com":  "got invalid UTF-8 sequence",
	}

	for encoded, expectedError := range errorTestcases {
		t.Logf("Testing encoded string: %s", encoded)
		_, err := decodeString(encoded)
		assert.EqualError(t, err, expectedError)
	}
}

func TestDecodeStringTrailingSpace(t *testing.T) {
	// A trailing space is significant only when escaped by an odd number of
	// backslashes. An even number leaves it unescaped and insignificant, so it
	// must be stripped rather than kept by the preceding backslash.
	testcases := map[string]string{
		`admin\ `:    "admin ",  // 1 backslash: escaped space, kept
		`admin\\ `:   `admin\`,  // 2 backslashes: literal '\', space stripped
		`admin\\\ `:  `admin\ `, // 3 backslashes: literal '\' + escaped space
		`admin\\\\ `: `admin\\`, // 4 backslashes: two literal '\', space stripped
	}
	for encoded, decoded := range testcases {
		decodedString, err := decodeString(encoded)
		if err != nil {
			t.Fatalf("decodeString(%q): %v", encoded, err)
		}
		assert.Equal(t, decoded, decodedString, "decodeString(%q)", encoded)
	}

	// Two DN strings that differ only by an insignificant trailing space must
	// compare equal under distinguishedNameMatch.
	a, err := ParseDN(`CN=admin\\`)
	assert.NoError(t, err)
	b, err := ParseDN(`CN=admin\\ `)
	assert.NoError(t, err)
	assert.True(t, a.Equal(b), `ParseDN("CN=admin\\") should equal ParseDN("CN=admin\\ ")`)
}

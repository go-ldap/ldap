package ldap

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/stretchr/testify/assert"
)

func TestConn_Bind(t *testing.T) {
	l, err := getTestConnection(false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	tests := []struct {
		name      string
		dn        string
		password  string
		wantError bool
		errorCode uint16
	}{
		{
			name:      "invalid credentials",
			dn:        "cn=admin," + baseDN,
			password:  "AAAAAAAAAA",
			wantError: true,
			errorCode: LDAPResultInvalidCredentials,
		},
		{
			name:      "no credentials",
			dn:        "",
			password:  "",
			wantError: true,
			errorCode: ErrorEmptyPassword,
		},
		{
			name:      "valid credentials",
			dn:        "cn=admin," + baseDN,
			password:  "admin123",
			wantError: false,
			errorCode: LDAPResultSuccess,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := l.Bind(tt.dn, tt.password)
			if tt.wantError {
				assert.Error(t, err)
				assert.Truef(t, IsErrorWithCode(err, tt.errorCode), "Expected error code %v, got %d", tt.errorCode, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestComputeResponseQuotesSpecialChars(t *testing.T) {
	// A username carrying a double quote or backslash must be emitted as a
	// properly escaped DIGEST-MD5 quoted string, otherwise it breaks out of
	// the username directive and injects further directives into the response.
	params := map[string]string{"realm": "example.com", "nonce": "abc"}
	resp, _, err := computeResponse(params, "ldap/host", `a"b\c`, "secret")
	assert.NoError(t, err)
	assert.Contains(t, resp, `username="a\"b\\c"`)
}

func TestComputeResponseQuotesServerRealm(t *testing.T) {
	// realm and nonce come from the server challenge and are echoed back
	// inside quoted strings, so they need the same escaping.
	params := map[string]string{"realm": `r"x`, "nonce": "abc"}
	resp, _, err := computeResponse(params, "ldap/host", "user", "secret")
	assert.NoError(t, err)
	assert.Contains(t, resp, `realm="r\"x"`)
}

func TestParseParamsUnescapesQuotedPair(t *testing.T) {
	// The DIGEST-MD5 challenge is sent by the server as comma-separated
	// directives whose values are quoted strings. Per RFC 2831 section 7.1 a
	// literal double quote or backslash inside such a value is sent as a
	// quoted-pair (\" or \\), so the parser has to unescape it. Without that
	// the value is truncated at the escaped quote and the bind fails.
	params, err := parseParams(`realm="a\"b",nonce="c\\d"`)
	assert.NoError(t, err)
	assert.Equal(t, `a"b`, params["realm"])
	assert.Equal(t, `c\d`, params["nonce"])
}

func TestParseParamsLinearWhitespace(t *testing.T) {
	// The DIGEST-MD5 challenge is an RFC 2068 #rule (RFC 2831 section 2.1.1),
	// so a conforming server may put optional linear whitespace around the
	// comma directive separators. Every directive after the first must still be
	// keyed by its name; otherwise the leading space makes realm/nonce lookups
	// in computeResponse return empty and the bind digest is computed over the
	// wrong parameters.
	params, err := parseParams(`realm="example.com", nonce="abc123" , qop=auth`)
	assert.NoError(t, err)
	assert.Equal(t, "example.com", params["realm"])
	assert.Equal(t, "abc123", params["nonce"])
	assert.Equal(t, "auth", params["qop"])

	// Whitespace inside a quoted value is still significant and must be kept.
	params, err = parseParams(`realm="a b", nonce="c d"`)
	assert.NoError(t, err)
	assert.Equal(t, "a b", params["realm"])
	assert.Equal(t, "c d", params["nonce"])
}

func TestComputeRspauthRFC2831Example(t *testing.T) {
	// Worked example from RFC 2831 section 4: user "chris", password
	// "secret", with the server's final message carrying
	// rspauth=ea40f60335c427b5527b84dbabcdfffd.
	x := "chris:elwood.innosoft.com:secret"
	a1 := bytes.NewBuffer(md5Hash([]byte(x)))
	a1.WriteString(":OA6MG9tEQGm2hh:OA6MHXh6VqTrRk")
	ha1 := hex.EncodeToString(md5Hash(a1.Bytes()))

	rspauth := computeRspauth(ha1, "OA6MG9tEQGm2hh", "OA6MHXh6VqTrRk", "imap/elwood.innosoft.com")
	assert.Equal(t, "ea40f60335c427b5527b84dbabcdfffd", rspauth)
}

// digestMD5Rspauth computes, from the digest-response directives a client
// sent and the shared password, the response-auth value a genuine server
// would return (RFC 2831 section 2.1.3).
func digestMD5Rspauth(creds map[string]string, password string) string {
	x := creds["username"] + ":" + creds["realm"] + ":" + password
	a1 := bytes.NewBuffer(md5Hash([]byte(x)))
	a1.WriteString(":" + creds["nonce"] + ":" + creds["cnonce"])
	ha1 := hex.EncodeToString(md5Hash(a1.Bytes()))
	return computeRspauth(ha1, creds["nonce"], creds["cnonce"], creds["digest-uri"])
}

// serveDigestMD5Bind scripts the server side of a DIGEST-MD5 bind on ptc: it
// answers the first bind request with a challenge and the digest-response
// with success, carrying the serverSaslCreds produced by rspauthFor (an empty
// string omits the field). Errors are not reported here: the exchange breaking
// off surfaces as a bind error on the client side under test.
func serveDigestMD5Bind(ptc *packetTranslatorConn, rspauthFor func(creds map[string]string) string) {
	bindResponse := func(msgID int64, code int64, saslCreds string) *ber.Packet {
		envelope := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		envelope.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "MessageID"))
		response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindResponse, nil, "")
		response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "Result Code"))
		response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Matched DN"))
		response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Diagnostic Message"))
		if saslCreds != "" {
			response.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ber.TagObjectDescriptor, saslCreds, "Server SASL Credentials"))
		}
		envelope.AppendChild(response)
		return envelope
	}

	go func() {
		req, err := ptc.ReceiveRequest()
		if err != nil {
			return
		}
		msgID, err := packetInt64At(req, 0)
		if err != nil {
			return
		}
		challenge := `realm="example.com",nonce="OA6MG9tEQGm2hh",qop="auth",charset=utf-8,algorithm=md5-sess`
		if err := ptc.SendResponse(bindResponse(msgID, LDAPResultSaslBindInProgress, challenge)); err != nil {
			return
		}

		req, err = ptc.ReceiveRequest()
		if err != nil {
			return
		}
		msgID, err = packetInt64At(req, 0)
		if err != nil {
			return
		}
		auth, err := packetChild(req.Children[1], 2)
		if err != nil {
			return
		}
		digestResponse, err := packetStringAt(auth, 1)
		if err != nil {
			return
		}
		creds, err := parseParams(digestResponse)
		if err != nil {
			return
		}
		_ = ptc.SendResponse(bindResponse(msgID, LDAPResultSuccess, rspauthFor(creds)))
	}()
}

func TestDigestMD5BindVerifiesRspauth(t *testing.T) {
	// The success bind response of a DIGEST-MD5 bind must carry the
	// response-auth value computed from the shared secret (RFC 2831 section
	// 2.1.3); verifying it is what authenticates the server. A server that
	// omits it or returns a wrong value never proved knowledge of the
	// password, so the bind has to fail instead of reporting success.
	tests := []struct {
		name       string
		rspauthFor func(creds map[string]string) string
		wantErr    string
	}{
		{
			name: "valid rspauth",
			rspauthFor: func(creds map[string]string) string {
				return "rspauth=" + digestMD5Rspauth(creds, "secret")
			},
		},
		{
			name:       "missing rspauth",
			rspauthFor: func(map[string]string) string { return "" },
			wantErr:    "server did not send rspauth",
		},
		{
			name: "mismatched rspauth",
			rspauthFor: func(map[string]string) string {
				return "rspauth=" + strings.Repeat("0", 32)
			},
			wantErr: "rspauth mismatch",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ptc := newPacketTranslatorConn()
			defer func() { _ = ptc.Close() }()
			conn := NewConn(ptc, false)
			conn.SetTimeout(time.Second)
			conn.Start()
			defer func() { _ = conn.Close() }()

			serveDigestMD5Bind(ptc, tt.rspauthFor)

			err := conn.MD5Bind("ldap.example.com", "user", "secret")
			if tt.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tt.wantErr)
			}
		})
	}
}

func TestConn_UnauthenticatedBind(t *testing.T) {
	l, err := getTestConnection(false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	err = l.UnauthenticatedBind("cn=admin," + baseDN)
	assert.Error(t, err)
	assert.Truef(t, IsErrorWithCode(err, LDAPResultUnwillingToPerform), "Expected LDAPResultUnwillingToPerform, got %v", err)
}

func TestDigestMD5BindRejectsSuccessWithoutChallenge(t *testing.T) {
	// A server that answers the initial DIGEST-MD5 bind request with success
	// never sent a digest-challenge, so no rspauth can have been verified.
	ptc := newPacketTranslatorConn()
	defer func() { _ = ptc.Close() }()
	conn := NewConn(ptc, false)
	conn.Start()
	defer func() { _ = conn.Close() }()

	go func() {
		req, err := ptc.ReceiveRequest()
		if err != nil {
			return
		}
		msgID, err := packetInt64At(req, 0)
		if err != nil {
			return
		}
		envelope := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		envelope.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "MessageID"))
		response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindResponse, nil, "")
		response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(LDAPResultSuccess), "Result Code"))
		response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Matched DN"))
		response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Diagnostic Message"))
		envelope.AppendChild(response)
		_ = ptc.SendResponse(envelope)
	}()

	err := conn.MD5Bind("ldap.example.com", "user", "secret")
	assert.ErrorContains(t, err, "without a digest-challenge")
}

func TestParseParamsRejectsMalformedAndDuplicateDirectives(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{name: "empty input", input: ""},
		{name: "empty directive name", input: `=abc`},
		{name: "empty directive after comma", input: `nonce="abc",=def`},
		{name: "whitespace inside directive name", input: `no nce="abc"`},
		{name: "trailing unquoted token after closing quote", input: `nonce="abc"injected`},
		{name: "adjacent quoted strings", input: `nonce="abc""def"`},
		{name: "whitespace inside unquoted value", input: `qop=auth extra`},
		{name: "separator inside unquoted value", input: `nonce=ab=cd`},
		{name: "duplicate nonce same case", input: `nonce="first",nonce="second"`},
		{name: "duplicate nonce mixed case", input: `Nonce="first",nonce="second"`},
		{name: "duplicate rspauth", input: `rspauth=00000000000000000000000000000000,rspauth=11111111111111111111111111111111`},
		{name: "duplicate qop", input: `nonce="abc",qop="auth",qop="auth-int"`},
		{name: "duplicate algorithm", input: `nonce="abc",algorithm=md5-sess,algorithm=md5`},
		{name: "nul byte in quoted value", input: "nonce=\"abc\x00def\""},
		{name: "crlf in quoted value", input: "nonce=\"abc\r\ndef\""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseParams(tt.input)
			assert.Error(t, err)
		})
	}

	// RFC 2831 section 2.1.1 permits multiple realm directives, UTF-8 / raw
	// high-byte values (must not be Latin-1 expanded byte-by-byte), and
	// case-insensitive directive names with optional linear whitespace around '='.
	params, err := parseParams("Realm = \"münchen.example.com\", realm=\"second.example.com\", Nonce = \"n1\x90\", QOP=\"auth, auth-int\"")
	assert.NoError(t, err)
	assert.Equal(t, "münchen.example.com", params["realm"])
	assert.Equal(t, "n1\x90", params["nonce"])
	assert.Equal(t, "auth, auth-int", params["qop"])
}

func TestComputeResponseValidatesChallengeSecurityDirectives(t *testing.T) {
	tests := []struct {
		name    string
		params  map[string]string
		wantErr string
	}{
		{
			name:    "missing nonce",
			params:  map[string]string{"realm": "example.com"},
			wantErr: "nonce",
		},
		{
			name:    "empty nonce",
			params:  map[string]string{"realm": "example.com", "nonce": ""},
			wantErr: "nonce",
		},
		{
			name:    "qop downgrade to auth when server requires auth-conf",
			params:  map[string]string{"realm": "example.com", "nonce": "abc", "qop": "auth-conf"},
			wantErr: "qop",
		},
		{
			name:    "qop downgrade to auth when server requires auth-int or auth-conf",
			params:  map[string]string{"realm": "example.com", "nonce": "abc", "qop": "auth-int,auth-conf"},
			wantErr: "qop",
		},
		{
			name:    "empty qop directive",
			params:  map[string]string{"realm": "example.com", "nonce": "abc", "qop": ""},
			wantErr: "qop",
		},
		{
			name:    "malformed qop list with empty item",
			params:  map[string]string{"realm": "example.com", "nonce": "abc", "qop": "auth,"},
			wantErr: "qop",
		},
		{
			name:    "malformed qop token with embedded space",
			params:  map[string]string{"realm": "example.com", "nonce": "abc", "qop": "au th"},
			wantErr: "qop",
		},
		{
			name:    "unsupported algorithm",
			params:  map[string]string{"realm": "example.com", "nonce": "abc", "algorithm": "md5"},
			wantErr: "algorithm",
		},
		{
			name:    "unsupported charset",
			params:  map[string]string{"realm": "example.com", "nonce": "abc", "charset": "iso-8859-1"},
			wantErr: "charset",
		},
		{
			name:   "qop list offering auth alongside auth-int",
			params: map[string]string{"realm": "example.com", "nonce": "abc", "qop": "auth-int, auth", "algorithm": "md5-sess", "charset": "utf-8"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, _, err := computeResponse(tt.params, "ldap/ldap.example.com", "user", "secret")
			if tt.wantErr != "" {
				assert.Error(t, err)
				assert.ErrorContains(t, err, tt.wantErr)
				assert.Empty(t, resp)
			} else {
				assert.NoError(t, err)
				assert.Contains(t, resp, "qop=auth")
			}
		})
	}
}

func TestDigestMD5BindAbortsBeforeSendingCredentialsOnWeakChallenge(t *testing.T) {
	// If an untrusted server sends a digest-challenge without a nonce or
	// requiring qop="auth-conf", the client must abort before transmitting a
	// second BindRequest containing a password-derived digest.
	for _, tc := range []struct {
		name      string
		challenge string
		wantErr   string
	}{
		{
			name:      "challenge missing nonce",
			challenge: `realm="example.com",qop="auth",algorithm=md5-sess`,
			wantErr:   "nonce",
		},
		{
			name:      "challenge requiring auth-conf only",
			challenge: `realm="example.com",nonce="OA6MG9tEQGm2hh",qop="auth-conf",algorithm=md5-sess`,
			wantErr:   "qop",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ptc := newPacketTranslatorConn()
			defer func() { _ = ptc.Close() }()
			conn := NewConn(ptc, false)
			conn.SetTimeout(time.Second)
			conn.Start()
			defer func() { _ = conn.Close() }()

			secondRequestSent := make(chan bool, 1)
			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				req, err := ptc.ReceiveRequest()
				if err != nil {
					return
				}
				msgID, err := packetInt64At(req, 0)
				if err != nil {
					return
				}
				env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
				env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "MessageID"))
				resp := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindResponse, nil, "")
				resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(LDAPResultSaslBindInProgress), "Result Code"))
				resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Matched DN"))
				resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Diagnostic Message"))
				resp.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ber.TagObjectDescriptor, tc.challenge, "Server SASL Credentials"))
				env.AppendChild(resp)
				_ = ptc.SendResponse(env)

				for {
					nextReq, err := ptc.ReceiveRequest()
					if err != nil {
						return
					}
					if op, err := packetChild(nextReq, 1); err == nil && op.ClassType == ber.ClassApplication && op.Tag == ApplicationBindRequest {
						secondRequestSent <- true
						return
					}
				}
			}()

			err := conn.MD5Bind("ldap.example.com", "user", "secret")
			assert.ErrorContains(t, err, tc.wantErr)
			_ = conn.Close()
			_ = ptc.Close()
			<-serverDone
			select {
			case <-secondRequestSent:
				t.Fatal("client transmitted digest-response credentials after invalid digest-challenge")
			default:
			}
		})
	}
}

func TestDigestMD5BindThreeStepRspauthAndControls(t *testing.T) {
	// RFC 2831 section 2.1.3 allows the server to deliver rspauth inside a
	// second saslBindInProgress (14) response, followed by an empty client
	// bind request and a final success (0) response without serverSaslCreds.
	// It must verify rspauth on step 2 (rejecting missing/wrong rspauth before
	// step 3) and must also work when response controls or optional referral
	// precede serverSaslCreds.
	tests := []struct {
		name       string
		step2Creds func(creds map[string]string) string
		step3Creds string
		withCtrl   bool
		wantErr    string
	}{
		{
			name: "valid 3-step rspauth with response controls",
			step2Creds: func(creds map[string]string) string {
				return "rspauth=" + digestMD5Rspauth(creds, "secret")
			},
			withCtrl: true,
		},
		{
			name: "3-step conflicting final rspauth rejected",
			step2Creds: func(creds map[string]string) string {
				return "rspauth=" + digestMD5Rspauth(creds, "secret")
			},
			step3Creds: "rspauth=" + strings.Repeat("0", 32),
			wantErr:    "rspauth mismatch",
		},
		{
			name:       "3-step missing rspauth rejected before step 3",
			step2Creds: func(map[string]string) string { return "" },
			wantErr:    "server did not send rspauth",
		},
		{
			name: "3-step wrong rspauth rejected before step 3",
			step2Creds: func(map[string]string) string {
				return "rspauth=" + strings.Repeat("f", 32)
			},
			wantErr: "rspauth mismatch",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ptc := newPacketTranslatorConn()
			defer func() { _ = ptc.Close() }()
			conn := NewConn(ptc, false)
			conn.SetTimeout(time.Second)
			conn.Start()
			defer func() { _ = conn.Close() }()

			buildResp := func(msgID, code int64, saslCreds string, addCtrl bool) *ber.Packet {
				env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
				env.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, msgID, "MessageID"))
				resp := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindResponse, nil, "")
				resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "Result Code"))
				resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Matched DN"))
				resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Diagnostic Message"))
				if saslCreds != "" {
					// Also include an optional [3] Referral before [7] serverSaslCreds
					// to verify tag-based lookup per RFC 4511 section 4.2.2.
					ref := ber.Encode(ber.ClassContext, ber.TypeConstructed, 3, nil, "Referral")
					ref.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ldap://ref.example.com", "URI"))
					resp.AppendChild(ref)
					resp.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ber.TagObjectDescriptor, saslCreds, "Server SASL Credentials"))
				}
				env.AppendChild(resp)
				if addCtrl {
					env.AppendChild(encodeControls([]Control{NewControlManageDsaIT(false)}))
				}
				return env
			}

			step3Received := make(chan bool, 1)
			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				req1, err := ptc.ReceiveRequest()
				if err != nil {
					return
				}
				id1, _ := packetInt64At(req1, 0)
				challenge := `realm="example.com",nonce="OA6MG9tEQGm2hh",qop="auth",charset=utf-8,algorithm=md5-sess`
				if err := ptc.SendResponse(buildResp(id1, LDAPResultSaslBindInProgress, challenge, tt.withCtrl)); err != nil {
					return
				}

				req2, err := ptc.ReceiveRequest()
				if err != nil {
					return
				}
				id2, _ := packetInt64At(req2, 0)
				auth, err := packetChild(req2.Children[1], 2)
				if err != nil {
					return
				}
				digestResp, err := packetStringAt(auth, 1)
				if err != nil {
					return
				}
				creds, err := parseParams(digestResp)
				if err != nil {
					return
				}
				if err := ptc.SendResponse(buildResp(id2, LDAPResultSaslBindInProgress, tt.step2Creds(creds), tt.withCtrl)); err != nil {
					return
				}

				req3, err := ptc.ReceiveRequest()
				if err != nil {
					return
				}
				step3Received <- true
				id3, _ := packetInt64At(req3, 0)
				_ = ptc.SendResponse(buildResp(id3, LDAPResultSuccess, tt.step3Creds, tt.withCtrl))
			}()

			res, err := conn.DigestMD5Bind(&DigestMD5BindRequest{
				Host:     "ldap.example.com",
				Username: "user",
				Password: "secret",
			})
			_ = conn.Close()
			_ = ptc.Close()
			<-serverDone
			if tt.wantErr == "" {
				assert.NoError(t, err)
				select {
				case <-step3Received:
				default:
					t.Fatal("expected client to complete step-3 bind round-trip")
				}
				if tt.withCtrl {
					assert.Len(t, res.Controls, 1)
				}
			} else {
				assert.ErrorContains(t, err, tt.wantErr)
				if tt.step3Creds == "" {
					select {
					case <-step3Received:
						t.Fatal("client sent step-3 bind request despite unverified step-2 rspauth")
					default:
					}
				}
			}
		})
	}
}

func FuzzDigestMD5Challenge(f *testing.F) {
	seeds := []string{
		`realm="example.com",nonce="OA6MG9tEQGm2hh",qop="auth",charset=utf-8,algorithm=md5-sess`,
		`realm="a\"b", nonce="c\\d" , qop="auth, auth-int"`,
		`rspauth=ea40f60335c427b5527b84dbabcdfffd`,
		`nonce="abc"injected`,
		`nonce="a",nonce="b"`,
		`=empty`,
		"0=\"00\",nonCe=\"\x90\"",
		`realm="münchen.example.com",nonce="OA6MG9tEQGm2hh",charset=utf-8`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, challenge string) {
		params, err := parseParams(challenge)
		if err != nil {
			return
		}
		const fixedCnonce = "0123456789abcdef0123456789abcdef"
		resp, _, err := computeResponseWithCnonce(params, "ldap/ldap.example.com", "user", "secret", fixedCnonce)
		if err != nil {
			return
		}
		parsedResp, err := parseParams(resp)
		if err != nil {
			t.Fatalf("generated digest-response %q failed parseParams: %v", resp, err)
		}
		if parsedResp["nonce"] != params["nonce"] || parsedResp["nonce"] == "" {
			t.Fatalf("nonce round-trip mismatch: got %q, want non-empty %q", parsedResp["nonce"], params["nonce"])
		}
		if parsedResp["realm"] != params["realm"] {
			t.Fatalf("realm round-trip mismatch: got %q, want %q", parsedResp["realm"], params["realm"])
		}
		if parsedResp["qop"] != "auth" {
			t.Fatalf("unexpected qop %q", parsedResp["qop"])
		}
	})
}

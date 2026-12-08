package ldap

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf16"

	"github.com/Azure/go-ntlmssp"
	ber "github.com/go-asn1-ber/asn1-ber"
	//lint:ignore SA1019 NTLM requires MD4; there is no secure replacement for the protocol.
	"golang.org/x/crypto/md4" //nolint:staticcheck
)

// SimpleBindRequest represents a username/password bind operation
type SimpleBindRequest struct {
	// Username is the name of the Directory object that the client wishes to bind as
	Username string
	// Password is the credentials to bind with
	Password string
	// Controls are optional controls to send with the bind request
	Controls []Control
	// AllowEmptyPassword sets whether the client allows binding with an empty password
	// (normally used for unauthenticated bind).
	AllowEmptyPassword bool
}

// SimpleBindResult contains the response from the server
type SimpleBindResult struct {
	Controls []Control
}

// NewSimpleBindRequest returns a bind request
func NewSimpleBindRequest(username string, password string, controls []Control) *SimpleBindRequest {
	return &SimpleBindRequest{
		Username:           username,
		Password:           password,
		Controls:           controls,
		AllowEmptyPassword: false,
	}
}

func (req *SimpleBindRequest) appendTo(envelope *ber.Packet) error {
	pkt := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindRequest, nil, "Bind Request")
	pkt.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "Version"))
	pkt.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, req.Username, "User Name"))
	pkt.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, req.Password, "Password"))

	envelope.AppendChild(pkt)
	if len(req.Controls) > 0 {
		envelope.AppendChild(encodeControls(req.Controls))
	}

	return nil
}

// SimpleBind performs the simple bind operation defined in the given request
func (l *Conn) SimpleBind(simpleBindRequest *SimpleBindRequest) (*SimpleBindResult, error) {
	if simpleBindRequest.Password == "" && !simpleBindRequest.AllowEmptyPassword {
		return nil, NewError(ErrorEmptyPassword, errors.New("ldap: empty password not allowed by the client"))
	}

	msgCtx, err := l.doRequest(simpleBindRequest)
	if err != nil {
		return nil, err
	}
	defer l.finishMessage(msgCtx)

	packet, err := l.readPacket(msgCtx)
	if err != nil {
		return nil, err
	}

	return decodeSimpleBindResult(packet)
}

// decodeSimpleBindResult decodes a bind response envelope, including any
// response controls. It is separated from the network loop so the full
// response decoder can be fuzzed directly.
func decodeSimpleBindResult(packet *ber.Packet) (*SimpleBindResult, error) {
	result := &SimpleBindResult{
		Controls: make([]Control, 0),
	}

	controls, ok, err := packetChildIfPresent(packet, 2)
	if err != nil {
		return nil, err
	}
	if ok {
		for _, child := range controls.Children {
			decodedChild, decodeErr := DecodeControl(child)
			if decodeErr != nil {
				return nil, fmt.Errorf("failed to decode child control: %w", decodeErr)
			}
			result.Controls = append(result.Controls, decodedChild)
		}
	}

	err = GetLDAPError(packet)
	return result, err
}

// Bind performs a bind with the given username and password.
//
// It does not allow unauthenticated bind (i.e. empty password). Use the UnauthenticatedBind method
// for that.
func (l *Conn) Bind(username, password string) error {
	req := &SimpleBindRequest{
		Username:           username,
		Password:           password,
		AllowEmptyPassword: false,
	}
	_, err := l.SimpleBind(req)
	return err
}

// UnauthenticatedBind performs an unauthenticated bind.
//
// A username may be provided for trace (e.g. logging) purpose only, but it is normally not
// authenticated or otherwise validated by the LDAP server.
//
// See https://tools.ietf.org/html/rfc4513#section-5.1.2 .
// See https://tools.ietf.org/html/rfc4513#section-6.3.1 .
func (l *Conn) UnauthenticatedBind(username string) error {
	req := &SimpleBindRequest{
		Username:           username,
		Password:           "",
		AllowEmptyPassword: true,
	}
	_, err := l.SimpleBind(req)
	return err
}

// DigestMD5BindRequest represents a digest-md5 bind operation
type DigestMD5BindRequest struct {
	Host string
	// Username is the name of the Directory object that the client wishes to bind as
	Username string
	// Password is the credentials to bind with
	Password string
	// Controls are optional controls to send with the bind request
	Controls []Control
}

func (req *DigestMD5BindRequest) appendTo(envelope *ber.Packet) error {
	request := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindRequest, nil, "Bind Request")
	request.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "Version"))
	request.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "User Name"))

	auth := ber.Encode(ber.ClassContext, ber.TypeConstructed, 3, "", "authentication")
	auth.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "DIGEST-MD5", "SASL Mech"))
	request.AppendChild(auth)
	envelope.AppendChild(request)
	if len(req.Controls) > 0 {
		envelope.AppendChild(encodeControls(req.Controls))
	}
	return nil
}

// DigestMD5BindResult contains the response from the server
type DigestMD5BindResult struct {
	Controls []Control
}

// MD5Bind performs a digest-md5 bind with the given host, username and password.
func (l *Conn) MD5Bind(host, username, password string) error {
	req := &DigestMD5BindRequest{
		Host:     host,
		Username: username,
		Password: password,
	}
	_, err := l.DigestMD5Bind(req)
	return err
}

// DigestMD5Bind performs the digest-md5 bind operation defined in the given request
func (l *Conn) DigestMD5Bind(digestMD5BindRequest *DigestMD5BindRequest) (*DigestMD5BindResult, error) {
	if digestMD5BindRequest.Password == "" {
		return nil, NewError(ErrorEmptyPassword, errors.New("ldap: empty password not allowed by the client"))
	}

	msgCtx, err := l.doRequest(digestMD5BindRequest)
	if err != nil {
		return nil, err
	}

	packet, err := l.readAndFinishBindPacket(msgCtx)
	if err != nil {
		return nil, err
	}
	l.Debug.Printf("%d: got response %p", msgCtx.id, packet)
	if l.Debug {
		if err = addLDAPDescriptions(packet); err != nil {
			return nil, err
		}
		ber.PrintPacket(packet)
	}

	result := &DigestMD5BindResult{
		Controls: make([]Control, 0),
	}
	controls, err := decodeBindControls(packet)
	if err != nil {
		return nil, err
	}
	result.Controls = controls

	var params map[string]string
	challenge, perr := packetChild(packet, 1)
	if perr == nil {
		child, perr := packetChild(challenge, 0)
		if perr != nil || child.Tag != ber.TagEnumerated {
			return result, GetLDAPError(packet)
		}
		code, perr := packetInt64(child)
		if perr != nil {
			return result, GetLDAPError(packet)
		}
		if code == LDAPResultSaslBindInProgress {
			credsData, hasCreds, cerr := findServerSaslCreds(challenge)
			if cerr != nil {
				return nil, cerr
			}
			if hasCreds {
				params, err = parseParams(string(credsData))
				if err != nil {
					return result, fmt.Errorf("parsing digest-challenge: %s", err)
				}
			}
		}
	}

	var (
		wantRspauth     string
		rspauthVerified bool
	)
	if len(params) > 0 {
		resp, rspauth, err := computeResponse(
			params,
			"ldap/"+strings.ToLower(digestMD5BindRequest.Host),
			digestMD5BindRequest.Username,
			digestMD5BindRequest.Password,
		)
		if err != nil {
			return nil, fmt.Errorf("compute digest-md5 response: %s", err)
		}
		wantRspauth = rspauth
		packet = ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Request")
		packet.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, l.nextMessageID(), "MessageID"))

		request := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindRequest, nil, "Bind Request")
		request.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "Version"))
		request.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "User Name"))

		auth := ber.Encode(ber.ClassContext, ber.TypeConstructed, 3, "", "authentication")
		auth.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "DIGEST-MD5", "SASL Mech"))
		auth.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, resp, "Credentials"))
		request.AppendChild(auth)
		packet.AppendChild(request)
		if len(digestMD5BindRequest.Controls) > 0 {
			packet.AppendChild(encodeControls(digestMD5BindRequest.Controls))
		}
		msgCtx, err = l.sendMessage(packet)
		if err != nil {
			return nil, fmt.Errorf("send message: %s", err)
		}
		step2ID := msgCtx.id
		packet, err = l.readAndFinishBindPacket(msgCtx)
		l.Debug.Printf("%d: got response %p", step2ID, packet)
		if err != nil {
			return nil, fmt.Errorf("read packet: %s", err)
		}

		controls, err = decodeBindControls(packet)
		if err != nil {
			return nil, err
		}
		if len(controls) > 0 {
			result.Controls = controls
		}

		response, rerr := packetChild(packet, 1)
		if rerr != nil {
			return result, GetLDAPError(packet)
		}
		if response.ClassType == ber.ClassApplication && response.TagType == ber.TypeConstructed {
			if _, rerr := packetChildCount(response, 3, -1, "bind response"); rerr == nil {
				resultCodeChild, rerr := packetChild(response, 0)
				if rerr != nil {
					return result, GetLDAPError(packet)
				}
				if ber.Type(resultCodeChild.Tag) == ber.Type(ber.TagInteger) || ber.Type(resultCodeChild.Tag) == ber.Type(ber.TagEnumerated) {
					resultCode, rerr := packetResultCode(resultCodeChild)
					if rerr != nil {
						return result, GetLDAPError(packet)
					}
					if resultCode == LDAPResultSaslBindInProgress {
						// Per RFC 2831 section 2.1.3 and section 4 (LDAP profile),
						// DIGEST-MD5 has a single digest-challenge; a second
						// saslBindInProgress (14) response after digest-response is
						// specifically the server's response-auth message, followed
						// by an empty client BindRequest and a final success (0)
						// BindResponse with no serverSaslCreds. Verify rspauth on
						// step 2 before sending step 3.
						if err := verifyDigestMD5Rspauth(packet, wantRspauth); err != nil {
							return result, err
						}
						rspauthVerified = true

						step3Ctx, err := l.doRequest(digestMD5BindRequest)
						if err != nil {
							return nil, err
						}
						step3ID := step3Ctx.id
						packet, err = l.readAndFinishBindPacket(step3Ctx)
						l.Debug.Printf("%d: got response %p", step3ID, packet)
						if err != nil {
							return nil, fmt.Errorf("read packet: %s", err)
						}
						controls, err = decodeBindControls(packet)
						if err != nil {
							return nil, err
						}
						if len(controls) > 0 {
							result.Controls = controls
						}
					}
				}
			} else {
				return result, GetLDAPError(packet)
			}
		}
	}

	err = GetLDAPError(packet)
	if err == nil {
		// A success that arrives before any digest-challenge was answered
		// means the DIGEST-MD5 exchange never ran, so there is no rspauth to
		// verify and the server has not authenticated itself.
		if wantRspauth == "" {
			return result, errors.New("digest-md5: bind succeeded without a digest-challenge, server has not authenticated itself")
		}
		if !rspauthVerified {
			err = verifyDigestMD5Rspauth(packet, wantRspauth)
		} else if protocolOp, perr := packetChild(packet, 1); perr == nil {
			if creds, found, cerr := findServerSaslCreds(protocolOp); cerr != nil {
				err = cerr
			} else if found && len(creds) > 0 {
				err = verifyDigestMD5Rspauth(packet, wantRspauth)
			}
		}
	}
	return result, err
}

func (l *Conn) readAndFinishBindPacket(msgCtx *messageContext) (*ber.Packet, error) {
	defer l.finishMessage(msgCtx)
	return l.readPacket(msgCtx)
}

func decodeBindControls(packet *ber.Packet) ([]Control, error) {
	controls := make([]Control, 0)
	ctrlPacket, ok, err := packetChildIfPresent(packet, 2)
	if err != nil {
		return nil, err
	}
	if ok {
		for _, child := range ctrlPacket.Children {
			decodedChild, decodeErr := DecodeControl(child)
			if decodeErr != nil {
				return nil, fmt.Errorf("failed to decode child control: %w", decodeErr)
			}
			controls = append(controls, decodedChild)
		}
	}
	return controls, nil
}

const tagServerSaslCreds ber.Tag = 7

// findServerSaslCreds locates the optional context-class [7] serverSaslCreds
// member of BindResponse (RFC 4511 section 4.2.2 & section 5.1), regardless of
// whether an optional [3] Referral precedes it, and rejects constructed or
// duplicate [7] members.
func findServerSaslCreds(protocolOp *ber.Packet) ([]byte, bool, error) {
	var (
		data  []byte
		found bool
	)
	for _, child := range protocolOp.Children {
		if child == nil || child.ClassType != ber.ClassContext || child.Tag != tagServerSaslCreds {
			continue
		}
		if child.TagType != ber.TypePrimitive {
			return nil, false, malformedf("constructed serverSaslCreds in bind response")
		}
		if found {
			return nil, false, malformedf("duplicate serverSaslCreds in bind response")
		}
		b, err := packetData(child)
		if err != nil {
			return nil, false, err
		}
		data = b
		found = true
	}
	return data, found, nil
}

// verifyDigestMD5Rspauth checks the response-auth value the server returns in
// the serverSaslCreds field of the bind response (RFC 2831 section 2.1.3).
// This step is what makes DIGEST-MD5 mutually authenticating: the resultCode
// alone would accept any server that claims success without knowing the
// password.
func verifyDigestMD5Rspauth(packet *ber.Packet, want string) error {
	protocolOp, err := packetChild(packet, 1)
	if err != nil {
		return err
	}
	data, found, err := findServerSaslCreds(protocolOp)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("digest-md5: server did not send rspauth, server has not authenticated itself")
	}
	params, err := parseParams(string(data))
	if err != nil {
		return fmt.Errorf("parsing rspauth: %s", err)
	}
	rspauth, ok := params["rspauth"]
	if !ok {
		return errors.New("digest-md5: server did not send rspauth, server has not authenticated itself")
	}
	if subtle.ConstantTimeCompare([]byte(rspauth), []byte(want)) != 1 {
		return errors.New("digest-md5: rspauth mismatch, server has not authenticated itself")
	}
	return nil
}

func isDigestTokenChar(c byte) bool {
	if c <= 0x20 || c >= 0x7f {
		return false
	}
	switch c {
	case '(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}':
		return false
	}
	return true
}

func isValidDigestToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigestTokenChar(s[i]) {
			return false
		}
	}
	return true
}

func hasDigestControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == 0x00 || s[i] == '\r' || s[i] == '\n' {
			return true
		}
	}
	return false
}

func parseParams(str string) (map[string]string, error) {
	m := make(map[string]string)
	var (
		key, value []byte
		state      int
		escaped    bool
		keyDone    bool
	)
	commit := func() error {
		k := string(key)
		if _, exists := m[k]; exists {
			// RFC 2831 section 2.1.1 permits multiple realm directives in a
			// digest-challenge; all other directives must appear at most once.
			if k != "realm" {
				return fmt.Errorf("duplicate directive %q", k)
			}
			return nil
		}
		m[k] = string(value)
		return nil
	}

	for i := 0; i <= len(str); i++ {
		switch state {
		case 0: // before directive name (skipping optional linear whitespace)
			if i == len(str) {
				return nil, fmt.Errorf("syntax error on %d", i)
			}
			if str[i] == ' ' || str[i] == '\t' {
				continue
			}
			if !isDigestTokenChar(str[i]) {
				return nil, fmt.Errorf("syntax error on %d", i)
			}
			key = append(key[:0], str[i])
			value = value[:0]
			keyDone = false
			state = 1
		case 1: // reading directive name or LWS before '='
			if i == len(str) {
				return nil, fmt.Errorf("syntax error on %d", i)
			}
			switch {
			case !keyDone && isDigestTokenChar(str[i]):
				key = append(key, str[i])
			case str[i] == ' ' || str[i] == '\t':
				keyDone = true
			case str[i] == '=':
				for j := range key {
					if key[j] >= 'A' && key[j] <= 'Z' {
						key[j] += 'a' - 'A'
					}
				}
				keyDone = false
				state = 2
			default:
				return nil, fmt.Errorf("syntax error on %d", i)
			}
		case 2: // before directive value (skipping optional linear whitespace)
			if i == len(str) {
				return nil, fmt.Errorf("syntax error on %d", i)
			}
			if str[i] == ' ' || str[i] == '\t' {
				continue
			}
			if str[i] == '"' {
				value = value[:0]
				state = 3
				continue
			}
			if !isDigestTokenChar(str[i]) {
				return nil, fmt.Errorf("syntax error on %d", i)
			}
			value = append(value[:0], str[i])
			state = 4
		case 3: // inside quoted-string
			if i == len(str) {
				return nil, fmt.Errorf("syntax error on %d", i)
			}
			if str[i] == 0x00 || str[i] == '\r' || str[i] == '\n' {
				return nil, fmt.Errorf("control character on %d", i)
			}
			switch {
			case escaped:
				// RFC 2831 section 7.1 quoted-pair: a backslash escapes the
				// following character, so the next byte is taken literally.
				value = append(value, str[i])
				escaped = false
			case str[i] == '\\':
				escaped = true
			case str[i] == '"':
				state = 5
			default:
				value = append(value, str[i])
			}
		case 4: // reading unquoted value
			if i == len(str) {
				if err := commit(); err != nil {
					return nil, err
				}
				break
			}
			switch {
			case str[i] == ',':
				if err := commit(); err != nil {
					return nil, err
				}
				key = key[:0]
				value = value[:0]
				state = 0
			case str[i] == ' ' || str[i] == '\t':
				state = 5
			case !isDigestTokenChar(str[i]):
				return nil, fmt.Errorf("syntax error on %d", i)
			default:
				value = append(value, str[i])
			}
		case 5: // after complete value (only optional LWS before ',' or EOF)
			if i == len(str) {
				if err := commit(); err != nil {
					return nil, err
				}
				break
			}
			if str[i] == ' ' || str[i] == '\t' {
				continue
			}
			if str[i] == ',' {
				if err := commit(); err != nil {
					return nil, err
				}
				key = key[:0]
				value = value[:0]
				state = 0
				continue
			}
			return nil, fmt.Errorf("syntax error on %d", i)
		}
	}
	return m, nil
}

func validateDigestChallenge(params map[string]string) error {
	// RFC 2831 section 2.1.1: nonce is required and must be non-empty.
	nonce := params["nonce"]
	if nonce == "" {
		return errors.New("digest-md5: challenge is missing a non-empty nonce")
	}
	if hasDigestControlChar(nonce) || hasDigestControlChar(params["realm"]) {
		return errors.New("digest-md5: challenge contains invalid control character")
	}
	// RFC 2831 section 2.1.1: qop defaults to "auth" when omitted, and the
	// client must fail if none of the server's qop-options are supported.
	if qopOpt, ok := params["qop"]; ok {
		offersAuth := false
		for _, raw := range strings.Split(qopOpt, ",") {
			tok := strings.Trim(raw, " \t")
			if tok == "" || !isValidDigestToken(tok) {
				return fmt.Errorf("digest-md5: malformed qop %q", qopOpt)
			}
			if strings.EqualFold(tok, "auth") {
				offersAuth = true
			}
		}
		if !offersAuth {
			return fmt.Errorf("digest-md5: server qop %q does not offer auth", qopOpt)
		}
	}
	if alg, ok := params["algorithm"]; ok && !strings.EqualFold(alg, "md5-sess") {
		return fmt.Errorf("digest-md5: unsupported algorithm %q", alg)
	}
	if charset, ok := params["charset"]; ok && !strings.EqualFold(charset, "utf-8") {
		return fmt.Errorf("digest-md5: unsupported charset %q", charset)
	}
	return nil
}

func computeResponse(params map[string]string, uri, username, password string) (string, string, error) {
	rb, err := randomBytes(16)
	if err != nil {
		return "", "", err
	}
	return computeResponseWithCnonce(params, uri, username, password, hex.EncodeToString(rb))
}

func computeResponseWithCnonce(params map[string]string, uri, username, password, cnonce string) (string, string, error) {
	if err := validateDigestChallenge(params); err != nil {
		return "", "", err
	}
	nc := "00000001"
	qop := "auth"
	x := username + ":" + params["realm"] + ":" + password
	y := md5Hash([]byte(x))

	a1 := bytes.NewBuffer(y)
	a1.WriteString(":" + params["nonce"] + ":" + cnonce)
	if len(params["authzid"]) > 0 {
		a1.WriteString(":" + params["authzid"])
	}
	a2 := bytes.NewBuffer([]byte("AUTHENTICATE"))
	a2.WriteString(":" + uri)
	ha1 := hex.EncodeToString(md5Hash(a1.Bytes()))
	ha2 := hex.EncodeToString(md5Hash(a2.Bytes()))

	kd := ha1
	kd += ":" + params["nonce"]
	kd += ":" + nc
	kd += ":" + cnonce
	kd += ":" + qop
	kd += ":" + ha2
	resp := hex.EncodeToString(md5Hash([]byte(kd)))
	return fmt.Sprintf(
		`username="%s",realm="%s",nonce="%s",cnonce="%s",nc=00000001,qop=%s,digest-uri="%s",response=%s`,
		quotedStringEscape(username),
		quotedStringEscape(params["realm"]),
		quotedStringEscape(params["nonce"]),
		cnonce,
		qop,
		quotedStringEscape(uri),
		resp,
	), computeRspauth(ha1, params["nonce"], cnonce, uri), nil
}

// computeRspauth returns the response-auth value the server is expected to
// send back after validating the digest-response (RFC 2831 section 2.1.3). It
// is derived like the digest-response, over the same nc and qop
// computeResponse uses, except that A2 carries no method before the colon.
func computeRspauth(ha1, nonce, cnonce, uri string) string {
	ha2 := hex.EncodeToString(md5Hash([]byte(":" + uri)))
	kd := ha1 + ":" + nonce + ":00000001:" + cnonce + ":auth:" + ha2
	return hex.EncodeToString(md5Hash([]byte(kd)))
}

// quotedStringEscape escapes the two characters that may not appear unescaped
// inside a DIGEST-MD5 quoted string per RFC 2831 section 7.1: the backslash
// and the double quote. The backslash is replaced first so the quotes escaped
// afterwards are not doubled.
func quotedStringEscape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func md5Hash(b []byte) []byte {
	hasher := md5.New()
	hasher.Write(b)
	return hasher.Sum(nil)
}

func randomBytes(length int) ([]byte, error) {
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

var externalBindRequest = requestFunc(func(envelope *ber.Packet) error {
	pkt := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindRequest, nil, "Bind Request")
	pkt.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "Version"))
	pkt.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "User Name"))

	saslAuth := ber.Encode(ber.ClassContext, ber.TypeConstructed, 3, "", "authentication")
	saslAuth.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "EXTERNAL", "SASL Mech"))
	saslAuth.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "SASL Cred"))

	pkt.AppendChild(saslAuth)

	envelope.AppendChild(pkt)

	return nil
})

// ExternalBind performs SASL/EXTERNAL authentication.
//
// Use ldap.DialURL("ldapi://") to connect to the Unix socket before ExternalBind.
//
// See https://tools.ietf.org/html/rfc4422#appendix-A
func (l *Conn) ExternalBind() error {
	msgCtx, err := l.doRequest(externalBindRequest)
	if err != nil {
		return err
	}
	defer l.finishMessage(msgCtx)

	packet, err := l.readPacket(msgCtx)
	if err != nil {
		return err
	}

	return GetLDAPError(packet)
}

// NTLMBind performs an NTLMSSP bind leveraging https://github.com/Azure/go-ntlmssp

// NTLMBindRequest represents an NTLMSSP bind operation
type NTLMBindRequest struct {
	// Domain is the AD Domain to authenticate too. If not specified, it will be grabbed from the NTLMSSP Challenge
	Domain string
	// Username is the name of the Directory object that the client wishes to bind as
	Username string
	// Password is the credentials to bind with
	Password string
	// AllowEmptyPassword sets whether the client allows binding with an empty password
	// (normally used for unauthenticated bind).
	AllowEmptyPassword bool
	// Hash is the hex NTLM hash to bind with. Password or hash must be provided
	Hash string
	// Controls are optional controls to send with the bind request
	Controls []Control
	// Negotiator allows to specify a custom NTLM negotiator.
	Negotiator NTLMNegotiator
}

// NTLMNegotiator is an abstraction of an NTLM implementation that produces and
// processes NTLM binary tokens.
type NTLMNegotiator interface {
	Negotiate(domain string, workstation string) ([]byte, error)
	ChallengeResponse(challenge []byte, username string, hash string) ([]byte, error)
}

func (req *NTLMBindRequest) appendTo(envelope *ber.Packet) (err error) {
	request := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindRequest, nil, "Bind Request")
	request.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "Version"))
	request.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "User Name"))

	var negMessage []byte

	// generate an NTLMSSP Negotiation message for the  specified domain (it can be blank)
	switch req.Negotiator {
	case nil:
		negMessage, err = ntlmssp.NewNegotiateMessage(req.Domain, "")
		if err != nil {
			return fmt.Errorf("create NTLM negotiate message: %s", err)
		}
	default:
		negMessage, err = req.Negotiator.Negotiate(req.Domain, "")
		if err != nil {
			return fmt.Errorf("create NTLM negotiate message with custom negotiator: %s", err)
		}
	}

	// append the generated NTLMSSP message as a TagEnumerated BER value
	auth := ber.Encode(ber.ClassContext, ber.TypePrimitive, ber.TagEnumerated, negMessage, "authentication")
	request.AppendChild(auth)
	envelope.AppendChild(request)
	if len(req.Controls) > 0 {
		envelope.AppendChild(encodeControls(req.Controls))
	}
	return nil
}

// NTLMBindResult contains the response from the server
type NTLMBindResult struct {
	Controls []Control
}

// NTLMBind performs an NTLMSSP Bind with the given domain, username and password
func (l *Conn) NTLMBind(domain, username, password string) error {
	req := &NTLMBindRequest{
		Domain:   domain,
		Username: username,
		Password: password,
	}
	_, err := l.NTLMChallengeBind(req)
	return err
}

// NTLMUnauthenticatedBind performs an bind with an empty password.
//
// A username is required. The anonymous bind is not (yet) supported by the go-ntlmssp library (https://github.com/Azure/go-ntlmssp/blob/819c794454d067543bc61d29f61fef4b3c3df62c/authenticate_message.go#L87)
//
// See https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/b38c36ed-2804-4868-a9ff-8dd3182128e4 part 3.2.5.1.2
func (l *Conn) NTLMUnauthenticatedBind(domain, username string) error {
	req := &NTLMBindRequest{
		Domain:             domain,
		Username:           username,
		Password:           "",
		AllowEmptyPassword: true,
	}
	_, err := l.NTLMChallengeBind(req)
	return err
}

// NTLMBindWithHash performs an NTLM Bind with an NTLM hash instead of plaintext password (pass-the-hash)
func (l *Conn) NTLMBindWithHash(domain, username, hash string) error {
	req := &NTLMBindRequest{
		Domain:   domain,
		Username: username,
		Hash:     hash,
	}
	_, err := l.NTLMChallengeBind(req)
	return err
}

// NTLMChallengeBind performs the NTLMSSP bind operation defined in the given request
func (l *Conn) NTLMChallengeBind(ntlmBindRequest *NTLMBindRequest) (*NTLMBindResult, error) {
	if !ntlmBindRequest.AllowEmptyPassword && ntlmBindRequest.Password == "" && ntlmBindRequest.Hash == "" {
		return nil, NewError(ErrorEmptyPassword, errors.New("ldap: empty password not allowed by the client"))
	}

	msgCtx, err := l.doRequest(ntlmBindRequest)
	if err != nil {
		return nil, err
	}
	defer l.finishMessage(msgCtx)
	packet, err := l.readPacket(msgCtx)
	if err != nil {
		return nil, err
	}
	l.Debug.Printf("%d: got response %p", msgCtx.id, packet)
	if l.Debug {
		if err = addLDAPDescriptions(packet); err != nil {
			return nil, err
		}
		ber.PrintPacket(packet)
	}
	result := &NTLMBindResult{
		Controls: make([]Control, 0),
	}
	var ntlmsspChallenge []byte

	// now find the NTLM Response Message
	_, hasControls, err := packetChildIfPresent(packet, 2)
	if err != nil {
		return nil, err
	}
	if !hasControls {
		protocolOp, perr := packetChild(packet, 1)
		if perr == nil {
			protocolOpChildren, cerr := packetChildCount(protocolOp, 3, -1, "bind response")
			if cerr != nil {
				return result, GetLDAPError(packet)
			}
			if len(protocolOpChildren) == 3 {
				child, perr := packetChild(protocolOp, 1)
				if perr != nil {
					return result, GetLDAPError(packet)
				}
				ntlmsspChallenge = child.ByteValue
				// Check to make sure we got the right message. It will always start with NTLMSSP
				if len(ntlmsspChallenge) < 7 || !bytes.Equal(ntlmsspChallenge[:7], []byte("NTLMSSP")) {
					return result, GetLDAPError(packet)
				}
				l.Debug.Printf("%d: found ntlmssp challenge", msgCtx.id)
			}
		}
	}
	if ntlmsspChallenge != nil {
		var err error
		var responseMessage []byte

		switch {
		case ntlmBindRequest.Hash == "" && ntlmBindRequest.Password == "" && !ntlmBindRequest.AllowEmptyPassword:
			err = fmt.Errorf("need a password or hash to generate reply")
		case ntlmBindRequest.Negotiator == nil && ntlmBindRequest.Hash != "":
			responseMessage, err = ntlmssp.NewAuthenticateMessage(ntlmsspChallenge, ntlmBindRequest.Username, ntlmBindRequest.Hash, &ntlmssp.AuthenticateMessageOptions{
				PasswordHashed: true,
			})
		case ntlmBindRequest.Negotiator == nil && (ntlmBindRequest.Password != "" || ntlmBindRequest.AllowEmptyPassword):
			// generate a response message to the challenge with the given Username/Password if password is provided
			responseMessage, err = ntlmssp.NewAuthenticateMessage(ntlmsspChallenge, ntlmBindRequest.Username, ntlmBindRequest.Password, nil)
		default:
			hash := ntlmBindRequest.Hash
			if len(hash) == 0 {
				hash = ntHash(ntlmBindRequest.Password)
			}

			responseMessage, err = ntlmBindRequest.Negotiator.ChallengeResponse(ntlmsspChallenge, ntlmBindRequest.Username, hash)
		}

		if err != nil {
			return result, fmt.Errorf("process NTLM challenge: %s", err)
		}

		packet = ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Request")
		packet.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, l.nextMessageID(), "MessageID"))

		request := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindRequest, nil, "Bind Request")
		request.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "Version"))
		request.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "User Name"))

		// append the challenge response message as a TagEmbeddedPDV BER value
		auth := ber.Encode(ber.ClassContext, ber.TypePrimitive, ber.TagEmbeddedPDV, responseMessage, "authentication")

		request.AppendChild(auth)
		packet.AppendChild(request)
		msgCtx, err = l.sendMessage(packet)
		if err != nil {
			return nil, fmt.Errorf("send message: %s", err)
		}
		defer l.finishMessage(msgCtx)
		packetResponse, ok := <-msgCtx.responses
		if !ok {
			return nil, NewError(ErrorNetwork, errors.New("ldap: response channel closed"))
		}
		packet, err = packetResponse.ReadPacket()
		l.Debug.Printf("%d: got response %p", msgCtx.id, packet)
		if err != nil {
			return nil, fmt.Errorf("read packet: %s", err)
		}

	}

	err = GetLDAPError(packet)
	return result, err
}

func ntHash(pass string) string {
	runes := utf16.Encode([]rune(pass))

	b := bytes.Buffer{}
	_ = binary.Write(&b, binary.LittleEndian, &runes)

	hash := md4.New()
	_, _ = hash.Write(b.Bytes())

	return hex.EncodeToString(hash.Sum(nil))
}

// GSSAPIClient interface is used as the client-side implementation for the
// GSSAPI SASL mechanism.
// Interface inspired by GSSAPIClient from golang.org/x/crypto/ssh
type GSSAPIClient interface {
	// InitSecContext initiates the establishment of a security context for
	// GSS-API between the client and server.
	// Initially the token parameter should be specified as nil.
	// The routine may return a outputToken which should be transferred to
	// the server, where the server will present it to AcceptSecContext.
	// If no token need be sent, InitSecContext will indicate this by setting
	// needContinue to false. To complete the context
	// establishment, one or more reply tokens may be required from the server;
	// if so, InitSecContext will return a needContinue which is true.
	// In this case, InitSecContext should be called again when the
	// reply token is received from the server, passing the reply token
	// to InitSecContext via the token parameters.
	// See RFC 4752 section 3.1.
	InitSecContext(target string, token []byte) (outputToken []byte, needContinue bool, err error)
	// InitSecContextWithOptions is the same as InitSecContext but allows for additional options to be passed to the context establishment.
	// See RFC 4752 section 3.1.
	InitSecContextWithOptions(target string, token []byte, options []int) (outputToken []byte, needContinue bool, err error)
	// NegotiateSaslAuth performs the last step of the Sasl handshake.
	// It takes a token, which, when unwrapped, describes the servers supported
	// security layers (first octet) and maximum receive buffer (remaining
	// three octets).
	// If the received token is unacceptable an error must be returned to abort
	// the handshake.
	// Outputs a signed token describing the client's selected security layer
	// and receive buffer size and optionally an authorization identity.
	// The returned token will be sent to the server and the handshake considered
	// completed successfully and the server authenticated.
	// See RFC 4752 section 3.1.
	NegotiateSaslAuth(token []byte, authzid string) ([]byte, error)
	// DeleteSecContext destroys any established secure context.
	DeleteSecContext() error
}

// GSSAPIBindRequest represents a GSSAPI SASL mechanism bind request.
// See rfc4752 and rfc4513 section 5.2.1.2.
type GSSAPIBindRequest struct {
	// Service Principal Name user for the service ticket. Eg. "ldap/<host>"
	ServicePrincipalName string
	// (Optional) Authorization entity
	AuthZID string
	// (Optional) Controls to send with the bind request
	Controls []Control
}

// GSSAPIBind performs the GSSAPI SASL bind using the provided GSSAPI client.
func (l *Conn) GSSAPIBind(client GSSAPIClient, servicePrincipal, authzid string) error {
	return l.GSSAPIBindRequest(client, &GSSAPIBindRequest{
		ServicePrincipalName: servicePrincipal,
		AuthZID:              authzid,
	})
}

// GSSAPIBindRequest performs the GSSAPI SASL bind using the provided GSSAPI client.
func (l *Conn) GSSAPIBindRequest(client GSSAPIClient, req *GSSAPIBindRequest) error {
	return l.GSSAPIBindRequestWithAPOptions(client, req, []int{})
}

// GSSAPIBindRequestWithAPOptions performs the GSSAPI SASL bind using the provided GSSAPI client and AP options.
func (l *Conn) GSSAPIBindRequestWithAPOptions(client GSSAPIClient, req *GSSAPIBindRequest, APOptions []int) error {
	//nolint:errcheck
	defer client.DeleteSecContext()

	var err error
	var reqToken []byte
	var recvToken []byte
	needInit := true
	for {
		if needInit {
			// Establish secure context between client and server.
			reqToken, needInit, err = client.InitSecContextWithOptions(req.ServicePrincipalName, recvToken, APOptions)
			if err != nil {
				return err
			}
		} else {
			// Secure context is set up, perform the last step of SASL handshake.
			reqToken, err = client.NegotiateSaslAuth(recvToken, req.AuthZID)
			if err != nil {
				return err
			}
		}
		// Send Bind request containing the current token and extract the
		// token sent by server.
		recvToken, err = l.saslBindTokenExchange(req.Controls, reqToken)
		if err != nil {
			return err
		}

		if !needInit && len(recvToken) == 0 {
			break
		}
	}

	return nil
}

func (l *Conn) saslBindTokenExchange(reqControls []Control, reqToken []byte) ([]byte, error) {
	// Construct LDAP Bind request with GSSAPI SASL mechanism.
	envelope := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Request")
	envelope.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, l.nextMessageID(), "MessageID"))

	request := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationBindRequest, nil, "Bind Request")
	request.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "Version"))
	request.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "User Name"))

	auth := ber.Encode(ber.ClassContext, ber.TypeConstructed, 3, "", "authentication")
	auth.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "GSSAPI", "SASL Mech"))
	if len(reqToken) > 0 {
		auth.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(reqToken), "Credentials"))
	}
	request.AppendChild(auth)
	envelope.AppendChild(request)
	if len(reqControls) > 0 {
		envelope.AppendChild(encodeControls(reqControls))
	}

	msgCtx, err := l.sendMessage(envelope)
	if err != nil {
		return nil, err
	}
	defer l.finishMessage(msgCtx)

	packet, err := l.readPacket(msgCtx)
	if err != nil {
		return nil, err
	}
	l.Debug.Printf("%d: got response %p", msgCtx.id, packet)
	if l.Debug {
		if err = addLDAPDescriptions(packet); err != nil {
			return nil, err
		}
		ber.PrintPacket(packet)
	}

	// https://www.rfc-editor.org/rfc/rfc4511#section-4.1.1
	// packet is an envelope
	// child 0 is message id
	// child 1 is protocolOp
	if _, err := packetChildCount(packet, 2, 2, "bind response"); err != nil {
		return nil, fmt.Errorf("bad bind response")
	}

	protocolOp, err := packetChild(packet, 1)
	if err != nil {
		return nil, fmt.Errorf("bad bind response")
	}
RESP:
	switch protocolOp.Description {
	case "Bind Response": // Bind Response
		// Bind Reponse is an LDAP Response (https://www.rfc-editor.org/rfc/rfc4511#section-4.1.9)
		// with an additional optional serverSaslCreds string (https://www.rfc-editor.org/rfc/rfc4511#section-4.2.2)
		// child 0 is resultCode
		resultCode, rcErr := packetChild(protocolOp, 0)
		if rcErr != nil || resultCode.Tag != ber.TagEnumerated {
			break RESP
		}
		code, rcErr := packetInt64(resultCode)
		if rcErr != nil {
			break RESP
		}
		switch code {
		case 14: // Sasl bind in progress
			referral, ok, refErr := packetChildIfPresent(protocolOp, 3)
			if refErr != nil || !ok {
				break RESP
			}
			switch referral.Description {
			case "Referral":
				if referral.ClassType != ber.ClassContext || referral.Tag != ber.TagObjectDescriptor || referral.Data == nil {
					break RESP
				}
				return io.ReadAll(referral.Data)
			}
			// Optional:
			//if len(protocolOp.Children) == 4 {
			//	serverSaslCreds := protocolOp.Children[4]
			//}
		case 0: // Success - Bind OK.
			// SASL layer in effect (if any) (See https://www.rfc-editor.org/rfc/rfc4513#section-5.2.1.4)
			// NOTE: SASL security layers are not supported currently.
			return nil, nil
		}
	}

	return nil, GetLDAPError(packet)
}

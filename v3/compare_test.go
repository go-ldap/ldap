package ldap

import (
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/stretchr/testify/assert"
)

func TestCompareRejectsResultCodeSuccess(t *testing.T) {
	// A CompareResponse carrying success instead of compareTrue or
	// compareFalse leaves the comparison unanswered, so it must not be
	// reported as a match failure the caller cannot tell apart from one the
	// server asserted. The local directory server always answers a compare
	// with compareTrue or compareFalse, so this malformed reply can only be
	// produced by a fake connection.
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
		response := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationCompareResponse, nil, "")
		response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(LDAPResultSuccess), "Result Code"))
		response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Matched DN"))
		response.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "Diagnostic Message"))
		envelope.AppendChild(response)
		_ = ptc.SendResponse(envelope)
	}()

	matched, err := conn.Compare("cn=user,dc=example,dc=com", "memberOf", "cn=blocked,dc=example,dc=com")
	assert.False(t, matched)
	assert.True(t, IsErrorWithCode(err, ErrorUnexpectedResponse), "got %v", err)
}

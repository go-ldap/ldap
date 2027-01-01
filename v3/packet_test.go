package ldap

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
)

// newTestEnvelope builds a small LDAP envelope-like SEQUENCE with the given
// children, used to exercise the structural accessors.
func newTestEnvelope(children ...*ber.Packet) *ber.Packet {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "envelope")
	for _, c := range children {
		p.AppendChild(c)
	}
	return p
}

func newTestString(s string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "s")
}

func newTestInt(i int64) *ber.Packet {
	return ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, i, "i")
}

func newTestBool(b bool) *ber.Packet {
	return ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, b, "b")
}

func TestPacketChild(t *testing.T) {
	envelope := newTestEnvelope(newTestInt(1), newTestString("two"))

	t.Run("valid index returns child", func(t *testing.T) {
		child, err := packetChild(envelope, 1)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got, _ := packetString(child); got != "two" {
			t.Fatalf("expected %q, got %q", "two", got)
		}
	})

	t.Run("out of range", func(t *testing.T) {
		for _, i := range []int{-1, 2, 99} {
			_, err := packetChild(envelope, i)
			if err == nil {
				t.Fatalf("index %d: expected error, got nil", i)
			}
			if !errors.Is(err, ErrMalformedPacket) {
				t.Fatalf("index %d: expected ErrMalformedPacket, got %v", i, err)
			}
		}
	})

	t.Run("nil packet", func(t *testing.T) {
		_, err := packetChild(nil, 0)
		if !errors.Is(err, ErrMalformedPacket) {
			t.Fatalf("expected ErrMalformedPacket, got %v", err)
		}
	})

	t.Run("nil child", func(t *testing.T) {
		p := newTestEnvelope()
		p.Children = append(p.Children, nil)
		_, err := packetChild(p, 0)
		if !errors.Is(err, ErrMalformedPacket) {
			t.Fatalf("expected ErrMalformedPacket, got %v", err)
		}
	})
}

func TestPacketChildIfPresent(t *testing.T) {
	envelope := newTestEnvelope(newTestString("only"))

	child, ok, err := packetChildIfPresent(envelope, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ok || child != nil {
		t.Fatalf("expected absent child, got ok=%v child=%v", ok, child)
	}

	child, ok, err = packetChildIfPresent(envelope, 0)
	if err != nil || !ok || child == nil {
		t.Fatalf("expected present child, got ok=%v child=%v err=%v", ok, child, err)
	}

	if _, _, err := packetChildIfPresent(nil, 0); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected ErrMalformedPacket for nil packet, got %v", err)
	}

	p := newTestEnvelope()
	p.Children = append(p.Children, nil)
	if _, _, err := packetChildIfPresent(p, 0); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected ErrMalformedPacket for nil child, got %v", err)
	}
}

func TestPacketLeafConversions(t *testing.T) {
	if s, err := packetString(newTestString("hello")); err != nil || s != "hello" {
		t.Fatalf("packetString: got %q, %v", s, err)
	}
	if i, err := packetInt64(newTestInt(42)); err != nil || i != 42 {
		t.Fatalf("packetInt64: got %d, %v", i, err)
	}
	if b, err := packetBool(newTestBool(true)); err != nil || !b {
		t.Fatalf("packetBool: got %v, %v", b, err)
	}
	if c, err := packetResultCode(newTestInt(49)); err != nil || c != 49 {
		t.Fatalf("packetResultCode: got %d, %v", c, err)
	}

	// A resultCode outside the uint16 range is malformed, not merely unknown:
	// narrowing it aliases it onto an unrelated code, and any multiple of 2^16
	// onto success(0).
	for _, code := range []int64{-1, -65536, 65536, 131072} {
		if _, err := packetResultCode(newTestInt(code)); !errors.Is(err, ErrMalformedPacket) {
			t.Fatalf("packetResultCode(%d): expected ErrMalformedPacket, got %v", code, err)
		}
	}

	// A field whose Value has the wrong Go type must produce a
	// malformed-packet error, never a panic.
	if _, err := packetString(newTestInt(1)); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("packetString(int): expected ErrMalformedPacket, got %v", err)
	}
	if _, err := packetInt64(newTestString("x")); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("packetInt64(string): expected ErrMalformedPacket, got %v", err)
	}
	if _, err := packetBool(newTestInt(1)); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("packetBool(int): expected ErrMalformedPacket, got %v", err)
	}
	if _, err := packetString(nil); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("packetString(nil): expected ErrMalformedPacket, got %v", err)
	}

	// A packet built without a data buffer must not panic on Data.Bytes().
	noData := &ber.Packet{Identifier: ber.Identifier{ClassType: ber.ClassUniversal, TagType: ber.TypePrimitive, Tag: ber.TagOctetString}}
	if _, err := packetData(noData); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("packetData(no data): expected ErrMalformedPacket, got %v", err)
	}
	if _, err := packetData(nil); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("packetData(nil): expected ErrMalformedPacket, got %v", err)
	}

	buf := newTestString("payload")
	data, err := packetData(buf)
	if err != nil {
		t.Fatalf("packetData: unexpected error: %v", err)
	}
	if string(data) != "payload" {
		t.Fatalf("packetData: expected %q, got %q", "payload", string(data))
	}
}

func TestPacketAtHelpers(t *testing.T) {
	envelope := newTestEnvelope(newTestString("dn"), newTestInt(7), newTestBool(false))

	if s, err := packetStringAt(envelope, 0); err != nil || s != "dn" {
		t.Fatalf("packetStringAt: got %q, %v", s, err)
	}
	if i, err := packetInt64At(envelope, 1); err != nil || i != 7 {
		t.Fatalf("packetInt64At: got %d, %v", i, err)
	}

	if _, err := packetStringAt(envelope, 99); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("out-of-range packetStringAt: expected ErrMalformedPacket, got %v", err)
	}
	if _, err := packetInt64At(envelope, 0); !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("wrong-type packetInt64At: expected ErrMalformedPacket, got %v", err)
	}
	if _, err := packetDataAt(envelope, 0); err != nil {
		// child 0 is a string with a data buffer, so this should succeed.
		t.Fatalf("unexpected packetDataAt error: %v", err)
	}
}

func TestPacketChildCount(t *testing.T) {
	three := newTestEnvelope(newTestString("a"), newTestString("b"), newTestString("c"))

	t.Run("returns children when in range", func(t *testing.T) {
		children, err := packetChildCount(three, 1, 3, "control")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(children) != 3 {
			t.Fatalf("expected 3 children, got %d", len(children))
		}
	})

	t.Run("min violated", func(t *testing.T) {
		_, err := packetChildCount(three, 4, -1, "control")
		if !errors.Is(err, ErrMalformedPacket) {
			t.Fatalf("expected ErrMalformedPacket, got %v", err)
		}
		if !strings.Contains(err.Error(), "expected 4 or more children, got 3") {
			t.Fatalf("unexpected message: %v", err)
		}
	})

	t.Run("max violated", func(t *testing.T) {
		_, err := packetChildCount(three, -1, 2, "control")
		if !errors.Is(err, ErrMalformedPacket) {
			t.Fatalf("expected ErrMalformedPacket, got %v", err)
		}
		if !strings.Contains(err.Error(), "expected at most 2 children, got 3") {
			t.Fatalf("unexpected message: %v", err)
		}
	})

	t.Run("exact count satisfied", func(t *testing.T) {
		if _, err := packetChildCount(three, 3, 3, "control"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("exact count violated", func(t *testing.T) {
		_, err := packetChildCount(three, 2, 2, "control")
		if !errors.Is(err, ErrMalformedPacket) {
			t.Fatalf("expected ErrMalformedPacket, got %v", err)
		}
		if !strings.Contains(err.Error(), "expected 2 children, got 3") {
			t.Fatalf("unexpected message: %v", err)
		}
	})

	t.Run("nil packet", func(t *testing.T) {
		_, err := packetChildCount(nil, 1, 3, "control")
		if !errors.Is(err, ErrMalformedPacket) {
			t.Fatalf("expected ErrMalformedPacket, got %v", err)
		}
	})
}

// TestMalformedfIsLDAPError verifies that structural decode failures carry an
// LDAP result code while remaining matchable against the sentinel cause.
func TestMalformedfIsLDAPError(t *testing.T) {
	err := malformedf("child index %d out of range", 5)
	if !IsErrorWithCode(err, ErrorMalformedPacket) {
		t.Fatalf("expected ErrorMalformedPacket code, got %v", err)
	}
	if !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected ErrMalformedPacket sentinel, got %v", err)
	}
	if !strings.Contains(err.Error(), "child index 5 out of range") {
		t.Fatalf("unexpected message: %v", err)
	}
}

func assertLDAPBool(t *testing.T, pkt *ber.Packet, want bool) {
	t.Helper()
	wantOctet := byte(0x00)
	if want {
		wantOctet = 0xff
	}
	if got := pkt.Data.Bytes(); !bytes.Equal(got, []byte{wantOctet}) {
		t.Fatalf("BOOLEAN value octets = %x, want %x", got, []byte{wantOctet})
	}
	if v, ok := pkt.Value.(bool); !ok || v != want {
		t.Fatalf("BOOLEAN Packet.Value = %T(%v), want bool(%v)", pkt.Value, pkt.Value, want)
	}
}

// TestRFC4511BooleanEncoding verifies that LDAP BOOLEAN protocol elements encode
// TRUE as 0xFF and FALSE as 0x00 per RFC 4511 section 5.1.
func TestRFC4511BooleanEncoding(t *testing.T) {
	t.Run("SearchRequest.TypesOnly", func(t *testing.T) {
		for _, typesOnly := range []bool{true, false} {
			env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Request")
			req := NewSearchRequest("dc=example,dc=com", ScopeWholeSubtree, NeverDerefAliases, 0, 0, typesOnly, "(objectClass=*)", nil, nil)
			if err := req.appendTo(env); err != nil {
				t.Fatalf("appendTo: %v", err)
			}
			// SearchRequest children: baseObject(0), scope(1), derefAliases(2), sizeLimit(3), timeLimit(4), typesOnly(5)
			assertLDAPBool(t, env.Children[0].Children[5], typesOnly)
		}
	})

	t.Run("ModifyDNRequest.DeleteOldRDN", func(t *testing.T) {
		for _, deleteOld := range []bool{true, false} {
			env := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Request")
			req := NewModifyDNRequest("uid=a,dc=example,dc=com", "uid=b", deleteOld, "")
			if err := req.appendTo(env); err != nil {
				t.Fatalf("appendTo: %v", err)
			}
			// ModifyDNRequest children: entry(0), newrdn(1), deleteoldrdn(2)
			assertLDAPBool(t, env.Children[0].Children[2], deleteOld)
		}
	})

	t.Run("ExtensibleMatch.dnAttributes", func(t *testing.T) {
		pkt, err := CompileFilter("(cn:dn:=foo)")
		if err != nil {
			t.Fatalf("CompileFilter: %v", err)
		}
		var found bool
		for _, child := range pkt.Children {
			if child.ClassType == ber.ClassContext && child.Tag == MatchingRuleAssertionDNAttributes {
				found = true
				assertLDAPBool(t, child, true)
			}
		}
		if !found {
			t.Fatal("dnAttributes child not found in compiled extensible match filter")
		}

		// When dnAttributes is FALSE (the default), the [4] element must be omitted.
		pktDefault, err := CompileFilter("(cn:=foo)")
		if err != nil {
			t.Fatalf("CompileFilter default: %v", err)
		}
		for _, child := range pktDefault.Children {
			if child.ClassType == ber.ClassContext && child.Tag == MatchingRuleAssertionDNAttributes {
				t.Fatal("dnAttributes child must be omitted when false")
			}
		}
	})

	t.Run("ControlString.Criticality", func(t *testing.T) {
		// Control children: controlType(0), criticality(1), controlValue(2)
		pkt := NewControlString("1.2.3.4", true, "val").Encode()
		assertLDAPBool(t, pkt.Children[1], true)
	})

	t.Run("ControlManageDsaIT.Criticality", func(t *testing.T) {
		// Control children: controlType(0), criticality(1)
		pkt := NewControlManageDsaIT(true).Encode()
		assertLDAPBool(t, pkt.Children[1], true)
	})

	t.Run("ControlMicrosoftSDFlags.Criticality", func(t *testing.T) {
		// Control children: controlType(0), criticality(1), controlValue(2)
		pkt := (&ControlMicrosoftSDFlags{Criticality: true, ControlValue: 1}).Encode()
		assertLDAPBool(t, pkt.Children[1], true)
	})

	t.Run("ControlServerSideSorting.Reverse", func(t *testing.T) {
		pkt := NewControlServerSideSortingWithSortKeys([]*SortKey{
			{AttributeType: "cn", Reverse: true},
			{AttributeType: "sn", Reverse: false},
		}).Encode()
		// Control children: controlType(0), controlValue OCTET STRING(1) holding SortKeyList
		sortKeyList, err := ber.DecodePacketErr(pkt.Children[1].Data.Bytes())
		if err != nil {
			t.Fatalf("DecodePacketErr: %v", err)
		}
		// SortKey[0] children: attributeType(0), reverseOrder [1] BOOLEAN(1)
		rev := sortKeyList.Children[0].Children[1]
		if got := rev.Data.Bytes(); !bytes.Equal(got, []byte{0xff}) {
			t.Fatalf("reverseOrder value octets = %x, want ff", got)
		}
		// SortKey[1] omits reverseOrder when FALSE (DEFAULT FALSE).
		if len(sortKeyList.Children[1].Children) != 1 {
			t.Fatalf("expected reverseOrder omitted when false, got %d children", len(sortKeyList.Children[1].Children))
		}
	})

	t.Run("ControlSyncRequest.CriticalityAndReloadHint", func(t *testing.T) {
		for _, reloadHint := range []bool{true, false} {
			pkt := NewControlSyncRequest(SyncRequestModeRefreshOnly, nil, reloadHint).Encode()
			// Control children: controlType(0), criticality(1), controlValue(2)
			assertLDAPBool(t, pkt.Children[1], true)
			// syncRequestValue children: mode(0), reloadHint(1)
			assertLDAPBool(t, pkt.Children[2].Children[0].Children[1], reloadHint)
		}
	})
}

// TestPacketInt64RejectsUndecodableContents covers an INTEGER or ENUMERATED
// whose contents go-asn1-ber cannot decode. ber.ParseInt64 reports contents
// longer than eight octets, and empty contents, as 0 with the error dropped, so
// a resultCode encoded either way used to read as success(0).
func TestPacketInt64RejectsUndecodableContents(t *testing.T) {
	// LDAPMessage { messageID 1, BindResponse { resultCode, "", "" } }, built
	// from the wire bytes up so the resultCode encoding can be malformed.
	envelope := func(resultCode []byte) []byte {
		op := append([]byte{0x0a, byte(len(resultCode))}, resultCode...)
		op = append(op, 0x04, 0x00, 0x04, 0x00)
		msg := append([]byte{0x02, 0x01, 0x01, 0x61, byte(len(op))}, op...)
		return append([]byte{0x30, byte(len(msg))}, msg...)
	}

	for _, tc := range []struct {
		name       string
		resultCode []byte
	}{
		// invalidCredentials(49) behind eight redundant leading zero octets.
		{"nine octets", append(make([]byte, 8), 0x31)},
		{"no octets", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packet, err := ber.DecodePacketErr(envelope(tc.resultCode))
			if err != nil {
				t.Fatalf("DecodePacketErr: %v", err)
			}
			if err := GetLDAPError(packet); !IsErrorWithCode(err, ErrorNetwork) {
				t.Fatalf("GetLDAPError: expected ErrorNetwork, got %v", err)
			}
		})
	}

	// The same resultCode in its conforming one-octet form still decodes.
	packet, err := ber.DecodePacketErr(envelope([]byte{0x31}))
	if err != nil {
		t.Fatalf("DecodePacketErr: %v", err)
	}
	if err := GetLDAPError(packet); !IsErrorWithCode(err, LDAPResultInvalidCredentials) {
		t.Fatalf("GetLDAPError: expected invalidCredentials, got %v", err)
	}
}

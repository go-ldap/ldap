package ldap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/stretchr/testify/assert"
)

// TestNewEntry tests that repeated calls to NewEntry return the same value with the same input
func TestNewEntry(t *testing.T) {
	dn := "testDN"
	attributes := map[string][]string{
		"alpha":   {"value"},
		"beta":    {"value"},
		"gamma":   {"value"},
		"delta":   {"value"},
		"epsilon": {"value"},
	}
	executedEntry := NewEntry(dn, attributes)

	for range 100 {
		testEntry := NewEntry(dn, attributes)
		if !reflect.DeepEqual(executedEntry, testEntry) {
			t.Fatalf("subsequent calls to NewEntry did not yield the same result:\n\texpected:\n\t%v\n\tgot:\n\t%v\n", executedEntry, testEntry)
		}
	}
}

func TestGetAttributeValue(t *testing.T) {
	dn := "testDN"
	attributes := map[string][]string{
		"Alpha":   {"value"},
		"bEta":    {"value"},
		"gaMma":   {"value"},
		"delTa":   {"value"},
		"epsiLon": {"value"},
	}
	entry := NewEntry(dn, attributes)
	if entry.GetAttributeValue("Alpha") != "value" {
		t.Errorf("failed to get attribute in original case")
	}

	if entry.GetEqualFoldAttributeValue("alpha") != "value" {
		t.Errorf("failed to get attribute in changed case")
	}
}

func TestEntry_Unmarshal(t *testing.T) {
	t.Run("passing a struct should fail", func(t *testing.T) {
		entry := &Entry{}

		type toStruct struct{}

		result := toStruct{}
		err := entry.Unmarshal(result)

		assert.NotNil(t, err)
	})

	t.Run("passing a ptr to string should fail", func(t *testing.T) {
		entry := &Entry{}

		str := "foo"
		err := entry.Unmarshal(&str)

		assert.NotNil(t, err)
	})

	t.Run("user struct be decoded", func(t *testing.T) {
		entry := &Entry{
			DN: "cn=mario,ou=Users,dc=go-ldap,dc=github,dc=com",
			Attributes: []*EntryAttribute{
				{
					Name:       "cn",
					Values:     []string{"mario"},
					ByteValues: nil,
				},
				{
					Name:       "mail",
					Values:     []string{"mario@go-ldap.com"},
					ByteValues: nil,
				},
				{
					Name:       "upn",
					Values:     []string{"mario@go-ldap.com.domain"},
					ByteValues: nil,
				},
				// Tests int value.
				{
					Name:       "id",
					Values:     []string{"2147483647"},
					ByteValues: nil,
				},
				// Tests int64 value.
				{
					Name:       "longId",
					Values:     []string{"9223372036854775807"},
					ByteValues: nil,
				},
				// Tests []byte value.
				{
					Name:   "data",
					Values: []string{"data"},
					ByteValues: [][]byte{
						[]byte("data"),
					},
				},
				// Tests time.Time value.
				{
					Name:       "createdTimestamp",
					Values:     []string{"202305041930Z"},
					ByteValues: nil,
				},
				// Tests *DN value
				{
					Name:       "owner",
					Values:     []string{"uid=foo,dc=example,dc=org"},
					ByteValues: nil,
				},
				// Tests []*DN value
				{
					Name:       "children",
					Values:     []string{"uid=bar,dc=example,dc=org", "uid=baz,dc=example,dc=org"},
					ByteValues: nil,
				},
			},
		}

		type User struct {
			Dn       string    `ldap:"dn"`
			Cn       string    `ldap:"cn"`
			Mail     string    `ldap:"mail"`
			UPN      *string   `ldap:"upn"`
			ID       int       `ldap:"id"`
			LongID   int64     `ldap:"longId"`
			Data     []byte    `ldap:"data"`
			Created  time.Time `ldap:"createdTimestamp"`
			Owner    *DN       `ldap:"owner"`
			Children []*DN     `ldap:"children"`
		}

		created, err := time.Parse("200601021504Z", "202305041930Z")
		if err != nil {
			t.Errorf("failed to parse ref time: %s", err)
		}
		owner, err := ParseDN("uid=foo,dc=example,dc=org")
		if err != nil {
			t.Errorf("failed to parse ref DN: %s", err)
		}
		var children []*DN
		for _, child := range []string{"uid=bar,dc=example,dc=org", "uid=baz,dc=example,dc=org"} {
			dn, err := ParseDN(child)
			if err != nil {
				t.Errorf("failed to parse child ref DN: %s", err)
			}
			children = append(children, dn)
		}

		UPN := "mario@go-ldap.com.domain"
		expect := &User{
			Dn:       "cn=mario,ou=Users,dc=go-ldap,dc=github,dc=com",
			Cn:       "mario",
			Mail:     "mario@go-ldap.com",
			UPN:      &UPN,
			ID:       2147483647,
			LongID:   9223372036854775807,
			Data:     []byte("data"),
			Created:  created,
			Owner:    owner,
			Children: children,
		}
		result := &User{}
		err = entry.Unmarshal(result)

		assert.Nil(t, err)
		assert.Equal(t, expect, result)
	})

	t.Run("dn tag typed destinations", func(t *testing.T) {
		type namedString string
		type dst struct {
			DN       string      `ldap:"dn"`
			Named    namedString `ldap:"dn"`
			DNPtr    *string     `ldap:"dn"`
			TypedDN  *DN         `ldap:"dn"`
			DNs      []string    `ldap:"dn"`
			TypedDNs []*DN       `ldap:"dn"`
			CN       string      `ldap:"cn"`
			Missing  string      `ldap:"missing"`
		}
		name := `cn=Amal\, Doe,dc=example`
		entry := NewEntry(name, map[string][]string{"cn": {"Amal"}})
		var got dst
		assert.NoError(t, entry.Unmarshal(&got))
		if assert.NotNil(t, got.TypedDN) {
			assert.Equal(t, "Amal, Doe", got.TypedDN.RDNs[0].Attributes[0].Value)
		}
		assert.Equal(t, []*DN{got.TypedDN}, got.TypedDNs)
		assert.Equal(t, name, got.DN)
		assert.Equal(t, namedString(name), got.Named)
		assert.Equal(t, &name, got.DNPtr)
		assert.Equal(t, []string{name}, got.DNs)
		assert.Equal(t, "Amal", got.CN)

		empty := ""
		var root dst
		assert.NoError(t, NewEntry("", nil).Unmarshal(&root))
		assert.Equal(t, []string{""}, root.DNs)
		assert.Equal(t, &empty, root.DNPtr)
		if assert.NotNil(t, root.TypedDN) {
			assert.Empty(t, root.TypedDN.String())
		}
		assert.Equal(t, []*DN{root.TypedDN}, root.TypedDNs)

		old := "old"
		oldDN, err := ParseDN("cn=old,dc=example")
		assert.NoError(t, err)
		pre := dst{
			DN: "old", DNPtr: &old, TypedDN: oldDN,
			DNs: []string{"old"}, TypedDNs: []*DN{oldDN}, Missing: "keep",
		}
		assert.NoError(t, entry.Unmarshal(&pre))
		assert.Equal(t, name, pre.DN)
		assert.Equal(t, &name, pre.DNPtr)
		assert.Equal(t, got.TypedDN, pre.TypedDN)
		assert.Equal(t, []string{"old", name}, pre.DNs)
		assert.Equal(t, []*DN{oldDN, got.TypedDN}, pre.TypedDNs)
		assert.Equal(t, "old", old)
		assert.Equal(t, "keep", pre.Missing)

		var bad struct {
			Flag bool `ldap:"dn"`
		}
		assert.ErrorContains(t, entry.Unmarshal(&bad), "expected field to be of type string")
	})

	t.Run("group struct be decoded", func(t *testing.T) {
		entry := &Entry{
			DN: "cn=DREAM_TEAM,ou=Groups,dc=go-ldap,dc=github,dc=com",
			Attributes: []*EntryAttribute{
				{
					Name:       "cn",
					Values:     []string{"DREAM_TEAM"},
					ByteValues: nil,
				},
				{
					Name:       "member",
					Values:     []string{"mario", "luigi", "browser"},
					ByteValues: nil,
				},
			},
		}

		type Group struct {
			DN      string   `ldap:"dn" yaml:"dn" json:"dn"`
			CN      string   `ldap:"cn" yaml:"cn" json:"cn"`
			Members []string `ldap:"member"`
		}

		expect := &Group{
			DN:      "cn=DREAM_TEAM,ou=Groups,dc=go-ldap,dc=github,dc=com",
			CN:      "DREAM_TEAM",
			Members: []string{"mario", "luigi", "browser"},
		}

		result := &Group{}
		err := entry.Unmarshal(result)

		assert.Nil(t, err)
		assert.Equal(t, expect, result)
	})
}

func TestEntry_UnmarshalFunc(t *testing.T) {
	conn, err := DialURL(ldapServer)
	if err != nil {
		t.Fatalf("Failed to connect: %s\n", err)
	}
	defer conn.Close()

	searchResult, err := conn.Search(&SearchRequest{
		BaseDN:     baseDN,
		Scope:      ScopeWholeSubtree,
		Filter:     "(cn=cis-fac)",
		Attributes: []string{"cn", "objectClass"},
	})
	if err != nil {
		t.Fatalf("Failed to search: %s\n", err)
	}

	type user struct {
		ObjectClass string `custom_tag:"objectClass"`
		CN          string `custom_tag:"cn"`
	}

	t.Run("expect custom unmarshal function to be successfull", func(t *testing.T) {
		for _, entry := range searchResult.Entries {
			var u user
			if err := entry.UnmarshalFunc(&u, func(entry *Entry, fieldType reflect.StructField, fieldValue reflect.Value) error {
				tagData, ok := fieldType.Tag.Lookup("custom_tag")
				if !ok {
					return nil
				}

				value := entry.GetAttributeValue(tagData)
				// log.Printf("Marshaling field %s with tag %s and value '%s'", fieldType.Name, tagData, value)
				fieldValue.SetString(value)
				return nil
			}); err != nil {
				t.Errorf("Failed to unmarshal entry: %s\n", err)
			}

			if u.CN != entry.GetAttributeValue("cn") {
				t.Errorf("UnmarshalFunc did not set the field correctly. Expected: %s, got: %s", entry.GetAttributeValue("cn"), u.CN)
			}
		}
	})

	t.Run("expect an error within the custom unmarshal function", func(t *testing.T) {
		for _, entry := range searchResult.Entries {
			var u user
			err := entry.UnmarshalFunc(&u, func(entry *Entry, fieldType reflect.StructField, fieldValue reflect.Value) error {
				return fmt.Errorf("error from custom unmarshal func on field: %s", fieldType.Name)
			})
			if err == nil {
				t.Errorf("UnmarshalFunc should have returned an error")
			}
		}
	})
}

func newPartialAttribute(name string, values ...string) *ber.Packet {
	attr := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "PartialAttribute")
	attr.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "Type"))
	vals := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "Vals")
	for _, v := range values {
		vals.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "Value"))
	}
	attr.AppendChild(vals)
	return attr
}

func TestUnpackAttributesMalformed(t *testing.T) {
	// A conforming attribute decodes as before.
	good := newPartialAttribute("cn", "first", "second")

	entries, err := unpackAttributes([]*ber.Packet{good})
	if err != nil {
		t.Fatalf("unexpected error for a well-formed attribute: %v", err)
	}
	if len(entries) != 1 || entries[0].Name != "cn" {
		t.Fatalf("unexpected entries: %v", entries)
	}
	if !reflect.DeepEqual(entries[0].Values, []string{"first", "second"}) {
		t.Errorf("unexpected attribute values: %v", entries[0].Values)
	}

	// A non-conforming attribute that omits the vals SET previously indexed
	// child.Children[1] out of range and panicked the search goroutine.
	missingVals := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "PartialAttribute")
	missingVals.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "broken", "Type"))

	if _, err := unpackAttributes([]*ber.Packet{good, missingVals}); err == nil {
		t.Fatal("expected an error for an attribute without vals")
	} else if !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected ErrMalformedPacket, got %v", err)
	}

	// A non-string attribute type previously failed the type assertion.
	badType := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "PartialAttribute")
	badType.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(1), "Type"))
	badType.AppendChild(ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "Vals"))

	if _, err := unpackAttributes([]*ber.Packet{badType}); err == nil {
		t.Fatal("expected an error for a non-string attribute type")
	} else if !errors.Is(err, ErrMalformedPacket) {
		t.Fatalf("expected ErrMalformedPacket, got %v", err)
	}
}

// TestReusedRequestSendsGivenCookie tests that a sync search that gets the same
// SearchRequest again sends a single control, with the cookie of that call.
func TestReusedRequestSendsGivenCookie(t *testing.T) {
	dirSync := func(cookie []byte) Control { return NewRequestControlDirSync(DirSyncObjectSecurity, 1000, cookie) }
	syncRequest := func(cookie []byte) Control {
		return NewControlSyncRequest(SyncRequestModeRefreshOnly, cookie, false)
	}
	for name, tt := range map[string]struct {
		control func(cookie []byte) Control
		search  func(l *Conn, req *SearchRequest, cookie []byte) error
	}{
		"DirSync": {dirSync, func(l *Conn, req *SearchRequest, cookie []byte) error {
			_, err := l.DirSync(req, DirSyncObjectSecurity, 1000, cookie)
			return err
		}},
		"DirSyncAsync": {dirSync, func(l *Conn, req *SearchRequest, cookie []byte) error {
			r := l.DirSyncAsync(context.Background(), req, 0, DirSyncObjectSecurity, 1000, cookie)
			r.Next()
			return r.Err()
		}},
		"Syncrepl": {syncRequest, func(l *Conn, req *SearchRequest, cookie []byte) error {
			r := l.Syncrepl(context.Background(), req, 0, SyncRequestModeRefreshOnly, cookie, false)
			r.Next()
			return r.Err()
		}},
	} {
		t.Run(name, func(t *testing.T) {
			server, client := net.Pipe()
			conn := NewConn(client, false)
			conn.Start()
			defer func() { _ = conn.Close() }()

			sent := make(chan []byte, 1)
			go func() {
				for {
					request, err := ber.ReadPacket(server)
					if err != nil {
						return
					}
					sent <- request.Children[2].Bytes()
					msgID, _ := packetInt64At(request, 0)
					_, _ = server.Write(newSearchDonePacket(msgID).Bytes())
				}
			}()

			searchRequest := testSearchRequest()
			for _, cookie := range []string{"", "first", "second", ""} {
				if err := tt.search(conn, searchRequest, []byte(cookie)); err != nil {
					t.Fatal(err)
				}
				want := encodeControls([]Control{tt.control([]byte(cookie))}).Bytes()
				if got := <-sent; !bytes.Equal(got, want) {
					t.Errorf("cookie %q: sent controls %q, want %q", cookie, got, want)
				}
			}
		})
	}
}

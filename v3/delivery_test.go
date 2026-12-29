package ldap

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

const testDeliveryOID = "1.3.6.1.4.1.99999.2"

// newSearchResultEntryPacket builds an LDAPMessage carrying a SearchResultEntry
// with no attributes.
func newSearchResultEntryPacket(msgID int64, dn string) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationSearchResultEntry, nil, "Search Result Entry")
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, "objectName"))
	op.AppendChild(ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attributes"))
	return newDecodeEnvelope(msgID, op)
}

// newExtendedResponsePacket builds an LDAPMessage carrying an ExtendedResponse.
func newExtendedResponsePacket(msgID int64, resultCode int64, name string, value []byte) *ber.Packet {
	var extra []*ber.Packet
	if name != "" {
		extra = append(extra, ber.NewString(ber.ClassContext, ber.TypePrimitive, 10, name, "responseName"))
	}
	if value != nil {
		extra = append(extra, ber.NewString(ber.ClassContext, ber.TypePrimitive, 11, string(value), "responseValue"))
	}
	return newDecodeEnvelope(msgID, newResultProtocolOp(ApplicationExtendedResponse, resultCode, extra...))
}

func newSearchDonePacket(msgID int64) *ber.Packet {
	return newDecodeEnvelope(msgID, newResultProtocolOp(ApplicationSearchResultDone, LDAPResultSuccess))
}

func testSearchRequest() *SearchRequest {
	return NewSearchRequest("dc=example,dc=com", ScopeWholeSubtree, NeverDerefAliases, 0, 0, false, "(objectClass=*)", nil, nil)
}

func startDeliveryConn(t *testing.T) (*Conn, *packetTranslatorConn) {
	t.Helper()
	ptc := newPacketTranslatorConn()
	conn := NewConn(ptc, false)
	conn.Start()
	t.Cleanup(func() { _ = ptc.Close(); _ = conn.Close() })
	return conn, ptc
}

// slowConsumerServer answers the first request with `count` messages built by
// stream and never ends it; every following request (an extended request) gets
// a successful ExtendedResponse.
func slowConsumerServer(ptc *packetTranslatorConn, count int, stream func(msgID int64, i int) *ber.Packet) {
	go func() {
		first := true
		for {
			request, err := ptc.ReceiveRequest()
			if err != nil {
				return
			}
			msgID, err := packetInt64At(request, 0)
			if err != nil {
				return
			}
			if first {
				first = false
				for i := 0; i < count; i++ {
					if ptc.SendResponse(stream(msgID, i)) != nil {
						return
					}
				}
				continue
			}
			_ = ptc.SendResponse(newExtendedResponsePacket(msgID, LDAPResultSuccess, "", nil))
		}
	}()
}

// requireOtherRequestCompletes runs an Extended request on conn while the
// stream of a previous request is not being consumed, and fails if it does not
// complete: a slow consumer must not block the other requests of the
// connection.
func requireOtherRequestCompletes(t *testing.T, conn *Conn) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := conn.Extended(NewExtendedRequest(testDeliveryOID, nil))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("second request: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the connection is blocked by the unconsumed responses of another request")
	}
}

// searchNextWithTimeout calls r.Next and fails the test if it blocks too long.
func searchNextWithTimeout(t *testing.T, r Response) bool {
	t.Helper()
	result := make(chan bool, 1)
	go func() { result <- r.Next() }()
	select {
	case ok := <-result:
		return ok
	case <-time.After(5 * time.Second):
		t.Fatal("Response.Next blocked")
		return false
	}
}

func TestSearchAsyncSlowConsumerDoesNotBlockConnection(t *testing.T) {
	conn, ptc := startDeliveryConn(t)
	const count = 10
	slowConsumerServer(ptc, count, func(msgID int64, i int) *ber.Packet {
		return newSearchResultEntryPacket(msgID, fmt.Sprintf("cn=%d,dc=example,dc=com", i))
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := conn.SearchAsync(ctx, testSearchRequest(), 1)
	time.Sleep(200 * time.Millisecond) // let the entries arrive while nobody calls Next

	requireOtherRequestCompletes(t, conn)

	// the entries were queued, not lost
	for i := 0; i < count; i++ {
		if !searchNextWithTimeout(t, r) {
			t.Fatalf("entry %d: %v", i, r.Err())
		}
		if want := fmt.Sprintf("cn=%d,dc=example,dc=com", i); r.Entry().DN != want {
			t.Fatalf("entry %d: %s, want %s", i, r.Entry().DN, want)
		}
	}
}

// TestInterleavedSearchAsyncOnOneConnection runs two searches on the same
// connection, with interleaved responses: each one receives its own entries, in
// order, while the other is not being read.
func TestInterleavedSearchAsyncOnOneConnection(t *testing.T) {
	conn, ptc := startDeliveryConn(t)
	const count = 50
	go func() {
		var ids []int64
		for len(ids) < 2 {
			request, err := ptc.ReceiveRequest()
			if err != nil {
				return
			}
			id, _ := packetInt64At(request, 0)
			ids = append(ids, id)
		}
		for i := 0; i < count; i++ {
			_ = ptc.SendResponse(newSearchResultEntryPacket(ids[0], fmt.Sprintf("cn=a%d", i)))
			_ = ptc.SendResponse(newSearchResultEntryPacket(ids[1], fmt.Sprintf("cn=b%d", i)))
		}
		_ = ptc.SendResponse(newSearchDonePacket(ids[0]))
		_ = ptc.SendResponse(newSearchDonePacket(ids[1]))
	}()
	ctx := context.Background()
	ra := conn.SearchAsync(ctx, testSearchRequest(), 0)
	time.Sleep(20 * time.Millisecond) // a is sent first
	rb := conn.SearchAsync(ctx, testSearchRequest(), 0)

	// read all of b first while a is not read, then all of a
	for _, s := range []struct {
		prefix string
		r      Response
	}{{"b", rb}, {"a", ra}} {
		for i := 0; i < count; i++ {
			if !searchNextWithTimeout(t, s.r) {
				t.Fatalf("%s %d: %v", s.prefix, i, s.r.Err())
			}
			if want := fmt.Sprintf("cn=%s%d", s.prefix, i); s.r.Entry().DN != want {
				t.Fatalf("got %s, want %s", s.r.Entry().DN, want)
			}
		}
		if searchNextWithTimeout(t, s.r) || s.r.Err() != nil {
			t.Fatalf("%s: end %v", s.prefix, s.r.Err())
		}
	}
}

// TestMessageContextForwardersExit checks that the per-request forwarder
// goroutines end with their request, also when the connection is closed while
// responses are still queued.
func TestMessageContextForwardersExit(t *testing.T) {
	ptc := newPacketTranslatorConn()
	conn := NewConn(ptc, false)
	conn.Start()
	go func() {
		first := true
		for {
			request, err := ptc.ReceiveRequest()
			if err != nil {
				return
			}
			msgID, _ := packetInt64At(request, 0)
			op, _ := packetChild(request, 1)
			if op != nil && op.Tag == ApplicationSearchRequest && first {
				first = false // the search stream: entries never read, never ended
				for i := 0; i < 10; i++ {
					_ = ptc.SendResponse(newSearchResultEntryPacket(msgID, fmt.Sprintf("cn=%d", i)))
				}
				continue
			}
			_ = ptc.SendResponse(newExtendedResponsePacket(msgID, LDAPResultSuccess, "", nil))
		}
	}()
	before := runtime.NumGoroutine()
	for i := 0; i < 200; i++ {
		if _, err := conn.Extended(NewExtendedRequest(testDeliveryOID, nil)); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	waitGoroutines(t, before)

	// responses queued and never read, then the connection is closed
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = conn.SearchAsync(ctx, testSearchRequest(), 1)
	time.Sleep(50 * time.Millisecond)
	_ = conn.Close()
	_ = ptc.Close()
	cancel()
	waitGoroutines(t, before-3) // reader, processMessages and the fake server are gone too
}

func waitGoroutines(t *testing.T, limit int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > limit {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines, expected at most %d: forwarders leaked", runtime.NumGoroutine(), limit)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func newQueuedPacket(i int) *PacketResponse {
	return &PacketResponse{Packet: ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(i), "i")}
}

// receiveQueued reads one response delivered by the forwarder.
func receiveQueued(t *testing.T, msgCtx *messageContext) *PacketResponse {
	t.Helper()
	select {
	case packet, ok := <-msgCtx.responses:
		if !ok {
			t.Fatal("the responses channel was closed")
		}
		return packet
	case <-time.After(5 * time.Second):
		t.Fatal("no response was delivered")
		return nil
	}
}

// fillQueue queues responses until sendResponse would wait: the forwarder
// holds one of them, ready to hand it over, and the queue holds the others.
func fillQueue(t *testing.T, msgCtx *messageContext) int {
	t.Helper()
	sent := 0
	for ; sent < maxQueuedResponses+1; sent++ {
		msgCtx.sendResponse(newQueuedPacket(sent))
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		msgCtx.mu.Lock()
		queued := len(msgCtx.queue)
		msgCtx.mu.Unlock()
		if queued == maxQueuedResponses {
			return sent
		}
		if time.Now().After(deadline) {
			t.Fatalf("the queue holds %d responses, want %d", queued, maxQueuedResponses)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestMessageContextQueueIsBounded(t *testing.T) {
	msgCtx := newMessageContext(1, nil)
	defer close(msgCtx.done)
	sent := fillQueue(t, msgCtx)
	queued := make(chan struct{})
	go func() {
		msgCtx.sendResponse(newQueuedPacket(sent))
		close(queued)
	}()
	select {
	case <-queued:
		t.Fatal("sendResponse queued a response beyond the limit")
	case <-time.After(200 * time.Millisecond):
	}
	for i := 0; i <= sent; i++ {
		if got := receiveQueued(t, msgCtx).Packet.Value.(int64); got != int64(i) {
			t.Fatalf("response %d delivered as %d", i, got)
		}
		if i == 0 {
			select {
			case <-queued:
			case <-time.After(5 * time.Second):
				t.Fatal("sendResponse still waits after the handler read a response")
			}
		}
	}
}

func TestMessageContextSendResponseReturnsWhenHandlerFinishes(t *testing.T) {
	msgCtx := newMessageContext(1, nil)
	sent := fillQueue(t, msgCtx)
	queued := make(chan struct{})
	go func() {
		msgCtx.sendResponse(newQueuedPacket(sent))
		close(queued)
	}()
	time.Sleep(100 * time.Millisecond)
	close(msgCtx.done)
	select {
	case <-queued:
	case <-time.After(5 * time.Second):
		t.Fatal("sendResponse still waits after the handler finished")
	}
}

func TestMessageContextQueueResponseIgnoresTheLimit(t *testing.T) {
	msgCtx := newMessageContext(1, nil)
	defer close(msgCtx.done)
	sent := fillQueue(t, msgCtx)
	last := make(chan struct{})
	go func() {
		msgCtx.queueResponse(&PacketResponse{Error: fmt.Errorf("closed")})
		msgCtx.closeResponses()
		close(last)
	}()
	select {
	case <-last:
	case <-time.After(5 * time.Second):
		t.Fatal("queueResponse waited for room in the queue")
	}
	for i := 0; i < sent; i++ {
		if got := receiveQueued(t, msgCtx).Packet.Value.(int64); got != int64(i) {
			t.Fatalf("response %d delivered as %d", i, got)
		}
	}
	if packet := receiveQueued(t, msgCtx); packet.Error == nil {
		t.Fatal("the last response is not the error")
	}
	select {
	case _, ok := <-msgCtx.responses:
		if ok {
			t.Fatal("a response was delivered after the last one")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the responses channel was not closed")
	}
}

func TestSearchAsyncSlowConsumerGetsTheTimeoutError(t *testing.T) {
	conn, ptc := startDeliveryConn(t)
	conn.SetTimeout(200 * time.Millisecond)
	const count = 3 * maxQueuedResponses
	go func() {
		request, err := ptc.ReceiveRequest()
		if err != nil {
			return
		}
		msgID, err := packetInt64At(request, 0)
		if err != nil {
			return
		}
		for i := 0; i < count; i++ {
			if ptc.SendResponse(newSearchResultEntryPacket(msgID, fmt.Sprintf("cn=%d,dc=example,dc=com", i))) != nil {
				return
			}
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := conn.SearchAsync(ctx, testSearchRequest(), 1)
	time.Sleep(500 * time.Millisecond)
	received := 0
	for searchNextWithTimeout(t, r) {
		if want := fmt.Sprintf("cn=%d,dc=example,dc=com", received); r.Entry().DN != want {
			t.Fatalf("entry %d: %s, want %s", received, r.Entry().DN, want)
		}
		received++
	}
	if received == count {
		t.Fatal("the search received every entry, but it should have timed out")
	}
	if err := r.Err(); err == nil {
		t.Fatalf("the search ended without error after %d of %d entries", received, count)
	}
}

// startStalledSearch starts a SearchAsync whose results are never read, with
// enough entries to fill its queue, and waits until processMessages is stuck
// on it.
func startStalledSearch(t *testing.T, conn *Conn, ptc *packetTranslatorConn) (Response, context.CancelFunc) {
	t.Helper()
	slowConsumerServer(ptc, 3*maxQueuedResponses, func(msgID int64, i int) *ber.Packet {
		return newSearchResultEntryPacket(msgID, fmt.Sprintf("cn=%d,dc=example,dc=com", i))
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r := conn.SearchAsync(ctx, testSearchRequest(), 1)
	time.Sleep(300 * time.Millisecond)
	return r, cancel
}

func TestCloseReturnsWhileAQueueIsFull(t *testing.T) {
	conn, ptc := startDeliveryConn(t)
	startStalledSearch(t, conn, ptc)
	closed := make(chan error, 1)
	go func() { closed <- conn.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Logf("Close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close is blocked by the full queue of a stalled request")
	}
}

func TestOtherRequestCompletesWhenTheStalledRequestTimesOut(t *testing.T) {
	conn, ptc := startDeliveryConn(t)
	conn.SetTimeout(time.Second)
	r, _ := startStalledSearch(t, conn, ptc)
	done := make(chan error, 1)
	go func() {
		_, err := conn.Extended(NewExtendedRequest(testDeliveryOID, nil))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("second request: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second request is still blocked after the stalled request timed out")
	}
	received := 0
	for searchNextWithTimeout(t, r) {
		if want := fmt.Sprintf("cn=%d,dc=example,dc=com", received); r.Entry().DN != want {
			t.Fatalf("entry %d: %s, want %s", received, r.Entry().DN, want)
		}
		received++
	}
	if err := r.Err(); err == nil {
		t.Fatalf("the stalled search ended without the timeout error after %d entries", received)
	}
}

func TestOtherRequestWaitsForAFullQueueUntilTheCallerCancels(t *testing.T) {
	conn, ptc := startDeliveryConn(t)
	_, cancel := startStalledSearch(t, conn, ptc)
	done := make(chan error, 1)
	go func() {
		_, err := conn.Extended(NewExtendedRequest(testDeliveryOID, nil))
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the second request completed while the queue of the stalled request was full: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("second request: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the second request is still blocked after the stalled request was cancelled")
	}
}

// TestAnswerBeforeDisconnectIsDelivered binds against a server that answers
// and disconnects right away: reader calls Close on the disconnection, and
// the answer, which arrived before it, must still reach the caller.
func TestAnswerBeforeDisconnectIsDelivered(t *testing.T) {
	const binds = 2000
	failures := 0
	var lastErr error
	for i := 0; i < binds; i++ {
		client, server := net.Pipe()
		go func() {
			defer func() { _ = server.Close() }()
			request, err := ber.ReadPacket(server)
			if err != nil {
				return
			}
			msgID, err := packetInt64At(request, 0)
			if err != nil {
				return
			}
			_, _ = server.Write(newDecodeEnvelope(msgID, newResultProtocolOp(ApplicationBindResponse, LDAPResultSuccess)).Bytes())
		}()
		conn := NewConn(client, false)
		conn.Start()
		if err := conn.Bind("cn=admin,dc=example,dc=com", "secret"); err != nil {
			failures++
			lastErr = err
		}
		_ = conn.Close()
	}
	if failures > 0 {
		t.Fatalf("%d of %d binds lost the answer sent before the disconnection: %v", failures, binds, lastErr)
	}
}

func TestCloseWithAFullQueueDoesNotSkipEntries(t *testing.T) {
	conn, ptc := startDeliveryConn(t)
	r, _ := startStalledSearch(t, conn, ptc)
	_ = conn.Close()
	received := 0
	for searchNextWithTimeout(t, r) {
		if want := fmt.Sprintf("cn=%d,dc=example,dc=com", received); r.Entry().DN != want {
			t.Fatalf("entry %d: %s, want %s", received, r.Entry().DN, want)
		}
		received++
	}
	if received < 3*maxQueuedResponses && r.Err() == nil {
		t.Fatalf("the search ended without error after %d of %d entries", received, 3*maxQueuedResponses)
	}
}

// The server sends the complete answer of a search, more than its queue holds,
// and disconnects without answering the other request. The other request must
// fail while nobody reads the search, and the search must still get every entry.
func TestDisconnectWhileAQueueIsFull(t *testing.T) {
	const count = maxQueuedResponses + 8 // few enough for reader to reach the disconnection
	client, server := net.Pipe()
	go func() {
		defer func() { _ = server.Close() }()
		var searchID int64
		for i := 0; i < 2; i++ {
			request, err := ber.ReadPacket(server)
			if err != nil {
				return
			}
			if request.Children[1].Tag == ApplicationSearchRequest {
				searchID, _ = packetInt64At(request, 0)
			}
		}
		for i := 0; i < count; i++ {
			_, _ = server.Write(newSearchResultEntryPacket(searchID, fmt.Sprintf("cn=%d", i)).Bytes())
		}
		_, _ = server.Write(newSearchDonePacket(searchID).Bytes())
	}()
	conn := NewConn(client, false)
	conn.Start()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = conn.Close() })
	r := conn.SearchAsync(ctx, testSearchRequest(), 1)
	other := make(chan error, 1)
	go func() {
		_, err := conn.Extended(NewExtendedRequest(testDeliveryOID, nil))
		other <- err
	}()
	select {
	case err := <-other:
		if err == nil {
			t.Fatal("the unanswered request ended without error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the unanswered request is blocked by the full queue of the search")
	}
	for i := 0; i < count; i++ {
		if !searchNextWithTimeout(t, r) {
			t.Fatalf("the search ended after %d of %d entries: %v", i, count, r.Err())
		}
		if want := fmt.Sprintf("cn=%d", i); r.Entry().DN != want {
			t.Fatalf("entry %d: %s, want %s", i, r.Entry().DN, want)
		}
	}
	if searchNextWithTimeout(t, r) || r.Err() != nil {
		t.Fatalf("after the last entry: %v", r.Err())
	}
}

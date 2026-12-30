package ldap

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

const (
	// MessageQuit causes the processMessages loop to exit
	MessageQuit = 0
	// MessageRequest sends a request to the server
	MessageRequest = 1
	// MessageResponse receives a response from the server
	MessageResponse = 2
	// MessageFinish indicates the client considers a particular message ID to be finished
	MessageFinish = 3
	// MessageTimeout indicates the client-specified timeout for a particular message ID has been reached
	MessageTimeout = 4
)

const (
	// DefaultLdapPort default ldap port for pure TCP connection
	DefaultLdapPort = "389"
	// DefaultLdapsPort default ldap port for SSL connection
	DefaultLdapsPort = "636"
)

// PacketResponse contains the packet or error encountered reading a response
type PacketResponse struct {
	// Packet is the packet read from the server
	Packet *ber.Packet
	// Error is an error encountered while reading
	Error error
}

// ReadPacket returns the packet or an error
func (pr *PacketResponse) ReadPacket() (*ber.Packet, error) {
	if (pr == nil) || (pr.Packet == nil && pr.Error == nil) {
		return nil, NewError(ErrorNetwork, errors.New("ldap: could not retrieve response"))
	}
	return pr.Packet, pr.Error
}

// maxQueuedResponses is the number of responses of one request that can wait
// in its queue for the request handler. When the queue is full, the next
// response waits until the handler reads one or finishes.
const maxQueuedResponses = 256

// messageContext delivers the responses of one request to its handler.
//
// processMessages, the single goroutine that dispatches the responses of every
// request of the connection, must not wait for a request handler as long as
// the handler keeps up: a handler that is slow, or that stopped reading (e.g. a
// SearchAsync whose caller does not call Next), would otherwise block the whole
// connection at its first unread response. The responses are therefore
// appended to a per-request queue of at most maxQueuedResponses elements, and
// a forwarder goroutine hands them, in order, to the handler through the
// responses channel. Only when the queue of a request is full does
// processMessages wait, until the handler reads or finishes: a stalled handler
// blocks the connection only once its queue is full, and no response is
// dropped.
type messageContext struct {
	id int64
	// close(done) should only be called from finishMessage()
	done chan struct{}
	// responses is read by the request handler. It is closed by the
	// forwarder once closeResponses has been called and the queue is
	// drained, or when done is closed.
	responses chan *PacketResponse

	mu     sync.Mutex
	queue  []*PacketResponse
	closed bool
	wake   chan struct{} // 1 slot: signals the forwarder
	space  chan struct{} // 1 slot: signals sendResponse that the queue has room

	// timedOut is closed by the request timer before it sends MessageTimeout,
	// and connClosing by Close before it takes messageMutex: in both cases
	// sendResponse stops waiting for room, so that processMessages reaches the
	// message that ends the request or the connection.
	timedOut    chan struct{}
	timeoutOnce sync.Once
	connClosing <-chan struct{}
	// truncated is set when a response was dropped because the connection
	// is closing: the later responses of the request are dropped too, so
	// that the request ends with the close error instead of missing a part.
	// It is only used by processMessages.
	truncated bool
}

// newMessageContext returns a messageContext and starts its forwarder.
// connClosing is the channel that Close closes on the connection.
func newMessageContext(id int64, connClosing <-chan struct{}) *messageContext {
	msgCtx := &messageContext{
		id:          id,
		done:        make(chan struct{}),
		responses:   make(chan *PacketResponse),
		wake:        make(chan struct{}, 1),
		space:       make(chan struct{}, 1),
		timedOut:    make(chan struct{}),
		connClosing: connClosing,
	}
	go msgCtx.forward()
	return msgCtx
}

// expire marks the request as timed out. It is called by the request timer
// before it sends MessageTimeout to processMessages.
func (msgCtx *messageContext) expire() {
	msgCtx.timeoutOnce.Do(func() { close(msgCtx.timedOut) })
}

func notify(signal chan struct{}) {
	select {
	case signal <- struct{}{}:
	default:
	}
}

// sendResponse queues a response for the request handler. When the queue is
// full it waits until the handler reads a response or finishes, so it never
// drops a response that the handler can still read. Once the request timed
// out it drops the responses: the request ends with the timeout error. When
// the connection is closing it still queues the responses while there is
// room, so an answer that arrived before the disconnection is delivered; it
// stops waiting for room only then, and drops that response and the later
// ones of the request, which ends with the close error. It should only be
// called within the processMessages() loop.
func (msgCtx *messageContext) sendResponse(packet *PacketResponse) {
	for {
		select {
		case <-msgCtx.done:
			return // the request handler will not read it
		case <-msgCtx.timedOut:
			return // the request ends with the timeout error
		default:
		}
		if msgCtx.truncated {
			return // a response was dropped: the request ends with the close error
		}
		msgCtx.mu.Lock()
		if msgCtx.closed {
			msgCtx.mu.Unlock()
			return
		}
		if len(msgCtx.queue) < maxQueuedResponses {
			msgCtx.queue = append(msgCtx.queue, packet)
			msgCtx.mu.Unlock()
			notify(msgCtx.wake)
			return
		}
		msgCtx.mu.Unlock()
		select {
		case <-msgCtx.space:
		case <-msgCtx.done:
			return
		case <-msgCtx.timedOut:
			return
		case <-msgCtx.connClosing:
			msgCtx.truncated = true
			return
		}
	}
}

// sendLastResponse queues the last response of a request, right before
// closeResponses, without waiting for room in the queue: the error that ends
// a request (connection closed, write failure, timeout) must neither block
// processMessages nor be lost. It exceeds maxQueuedResponses by at most one
// element. It should only be called within the processMessages() loop.
func (msgCtx *messageContext) sendLastResponse(packet *PacketResponse) {
	select {
	case <-msgCtx.done:
		return // the request handler will not read it
	default:
	}
	msgCtx.mu.Lock()
	if !msgCtx.closed {
		msgCtx.queue = append(msgCtx.queue, packet)
	}
	msgCtx.mu.Unlock()
	notify(msgCtx.wake)
}

// closeResponses marks the end of the responses: the responses channel is
// closed after the queued responses have been delivered. It should only be
// called within the processMessages() loop.
func (msgCtx *messageContext) closeResponses() {
	msgCtx.mu.Lock()
	msgCtx.closed = true
	msgCtx.mu.Unlock()
	notify(msgCtx.wake)
}

// forward hands the queued responses to the request handler, in order. It
// closes the responses channel after the last one once closeResponses has
// been called, and it stops, dropping what is left, as soon as the handler is
// done.
func (msgCtx *messageContext) forward() {
	defer close(msgCtx.responses)
	for {
		msgCtx.mu.Lock()
		if len(msgCtx.queue) > 0 {
			packet := msgCtx.queue[0]
			msgCtx.queue[0] = nil
			msgCtx.queue = msgCtx.queue[1:]
			if len(msgCtx.queue) == 0 {
				msgCtx.queue = nil // release the backing array
			}
			msgCtx.mu.Unlock()
			notify(msgCtx.space)
			select {
			case msgCtx.responses <- packet:
			case <-msgCtx.done:
				return
			}
			continue
		}
		closed := msgCtx.closed
		msgCtx.mu.Unlock()
		if closed {
			return
		}
		select {
		case <-msgCtx.wake:
		case <-msgCtx.done:
			return
		}
	}
}

type messagePacket struct {
	Op        int
	MessageID int64
	Packet    *ber.Packet
	Context   *messageContext
}

type sendMessageFlags uint

const (
	startTLS sendMessageFlags = 1 << iota
)

// Conn represents an LDAP Connection
type Conn struct {
	// requestTimeout is loaded atomically
	// so we need to ensure 64-bit alignment on 32-bit platforms.
	// https://github.com/go-ldap/ldap/pull/199
	requestTimeout      int64
	conn                net.Conn
	isTLS               bool
	closing             uint32
	closeErr            atomic.Value
	isStartingTLS       bool
	Debug               debugging
	chanConfirm         chan struct{}
	chanClosing         chan struct{}
	closingOnce         sync.Once
	messageContexts     map[int64]*messageContext
	chanMessage         chan *messagePacket
	chanMessageID       chan int64
	wgClose             sync.WaitGroup
	outstandingRequests uint
	messageMutex        sync.Mutex

	// errMutex guards err only. It is a leaf lock: processMessages and reader
	// record errors while another goroutine may hold messageMutex, so err must
	// not share messageMutex or those writers could deadlock.
	errMutex sync.Mutex
	err      error
}

var _ Client = &Conn{}

// DefaultTimeout is a package-level variable that sets the timeout value
// used for the Dial and DialTLS methods.
//
// WARNING: since this is a package-level variable, setting this value from
// multiple places will probably result in undesired behaviour.
var DefaultTimeout = 60 * time.Second

// DialOpt configures DialContext.
type DialOpt func(*DialContext)

// DialWithDialer updates net.Dialer in DialContext.
func DialWithDialer(d *net.Dialer) DialOpt {
	return func(dc *DialContext) {
		dc.dialer = d
	}
}

// DialWithTLSConfig updates tls.Config in DialContext.
func DialWithTLSConfig(tc *tls.Config) DialOpt {
	return func(dc *DialContext) {
		dc.tlsConfig = tc
	}
}

// DialWithTLSDialer is a wrapper for DialWithTLSConfig with the option to
// specify a net.Dialer to for example define a timeout or a custom resolver.
//
// Deprecated:  Use DialWithDialer and DialWithTLSConfig instead
func DialWithTLSDialer(tlsConfig *tls.Config, dialer *net.Dialer) DialOpt {
	return func(dc *DialContext) {
		dc.tlsConfig = tlsConfig
		dc.dialer = dialer
	}
}

// DialContext contains necessary parameters to dial the given ldap URL.
type DialContext struct {
	dialer    *net.Dialer
	tlsConfig *tls.Config
}

func (dc *DialContext) dial(u *url.URL) (net.Conn, error) {
	if u.Scheme == "ldapi" {
		// RFC 4516 (and draft-chu-ldap-ldapi) put the socket path in the
		// host component, percent-encoded; the path is an optional DN.
		// parseLDAPURL has already decoded the host. Accept the older
		// ldapi:///path form too so existing callers keep working.
		path := u.Host
		if path == "" {
			path = u.Path
		}
		if path == "" || path == "/" {
			path = "/var/run/slapd/ldapi"
		}
		return dc.dialer.Dial("unix", path)
	}

	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		// we assume that error is due to missing port
		host = u.Host
		port = ""
	}

	switch u.Scheme {
	case "cldap":
		if port == "" {
			port = DefaultLdapPort
		}
		return dc.dialer.Dial("udp", net.JoinHostPort(host, port))
	case "ldap":
		if port == "" {
			port = DefaultLdapPort
		}
		return dc.dialer.Dial("tcp", net.JoinHostPort(host, port))
	case "ldaps":
		if port == "" {
			port = DefaultLdapsPort
		}
		return tls.DialWithDialer(dc.dialer, "tcp", net.JoinHostPort(host, port), dc.tlsConfig)
	}

	return nil, fmt.Errorf("unknown scheme '%s'", u.Scheme)
}

// Dial connects to the given address on the given network using net.Dial
// and then returns a new Conn for the connection.
//
// Deprecated:  Use DialURL instead.
func Dial(network, addr string) (*Conn, error) {
	c, err := net.DialTimeout(network, addr, DefaultTimeout)
	if err != nil {
		return nil, NewError(ErrorNetwork, err)
	}
	conn := NewConn(c, false)
	conn.Start()
	return conn, nil
}

// DialTLS connects to the given address on the given network using tls.Dial
// and then returns a new Conn for the connection.
//
// Deprecated:  Use DialURL instead.
func DialTLS(network, addr string, config *tls.Config) (*Conn, error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: DefaultTimeout}, network, addr, config)
	if err != nil {
		return nil, NewError(ErrorNetwork, err)
	}
	conn := NewConn(c, true)
	conn.Start()
	return conn, nil
}

// parseLDAPURL parses an LDAP URL. It defers to net/url for the common
// ldap/ldaps/cldap schemes, but handles ldapi specially: the spec puts the
// unix socket path in the host, percent-encoded with %2F, and net/url rejects
// that as invalid. Pull the host out manually and decode it.
func parseLDAPURL(addr string) (*url.URL, error) {
	const ldapi = "ldapi://"
	if !strings.HasPrefix(addr, ldapi) {
		return url.Parse(addr)
	}
	rest := addr[len(ldapi):]
	host, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		host, path = rest[:i], rest[i:]
	}
	decodedHost, err := url.PathUnescape(host)
	if err != nil {
		return nil, fmt.Errorf("ldapi: invalid host %q: %w", host, err)
	}
	return &url.URL{Scheme: "ldapi", Host: decodedHost, Path: path}, nil
}

// DialSRV looks up the SRV records for service in domain and connects to the first available server.
// The scheme must be "ldap" or "ldaps", and the service is usually "ldap".
// SRV records can be spoofed, so use TLS and set ServerName to a name you trust.
func DialSRV(scheme string, service string, domain string, opts ...DialOpt) (*Conn, error) {
	if scheme != "ldap" && scheme != "ldaps" {
		return nil, NewError(ErrorNetwork, fmt.Errorf("ldap: unsupported scheme %q for SRV discovery", scheme))
	}

	servers, err := ResolveSRV(service, domain, opts...)
	if err != nil {
		return nil, err
	}

	return dialServers(scheme, servers, opts...)
}

// dialServers connects to the first available server. The list must not be empty.
func dialServers(scheme string, servers []*net.SRV, opts ...DialOpt) (*Conn, error) {
	var errs []error
	for _, server := range servers {
		// RFC 2782: a target of "." means the service is not available. Trimming it would leave
		// an empty host, which dials the local machine.
		if server.Target == "." {
			errs = append(errs, errors.New("ldap: service not available"))
			continue
		}

		addr := net.JoinHostPort(strings.TrimSuffix(server.Target, "."), strconv.Itoa(int(server.Port)))
		conn, err := DialURL(scheme+"://"+addr, opts...)
		if err == nil {
			return conn, nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", addr, err))
	}

	return nil, NewError(ErrorNetwork, errors.Join(errs...))
}

// DialURL connects to the given ldap URL.
// The following schemas are supported: ldap://, ldaps://, ldapi://,
// and cldap:// (RFC1798, deprecated but used by Active Directory).
// On success a new Conn for the connection is returned.
func DialURL(addr string, opts ...DialOpt) (*Conn, error) {
	u, err := parseLDAPURL(addr)
	if err != nil {
		return nil, NewError(ErrorNetwork, err)
	}

	var dc DialContext
	for _, opt := range opts {
		opt(&dc)
	}
	if dc.dialer == nil {
		dc.dialer = &net.Dialer{Timeout: DefaultTimeout}
	}

	c, err := dc.dial(u)
	if err != nil {
		return nil, NewError(ErrorNetwork, err)
	}

	conn := NewConn(c, u.Scheme == "ldaps")
	conn.Start()
	return conn, nil
}

// NewConn returns a new Conn using conn for network I/O.
func NewConn(conn net.Conn, isTLS bool) *Conn {
	l := &Conn{
		conn:            conn,
		chanConfirm:     make(chan struct{}),
		chanClosing:     make(chan struct{}),
		chanMessageID:   make(chan int64),
		chanMessage:     make(chan *messagePacket, 10),
		messageContexts: map[int64]*messageContext{},
		requestTimeout:  0,
		isTLS:           isTLS,
	}
	l.wgClose.Add(1)
	return l
}

// Start initialises goroutines to read replies and process messages.
// Warning: Calling this function in addition to Dial or DialURL
// may cause race conditions.
//
// See: https://github.com/go-ldap/ldap/issues/356
func (l *Conn) Start() {
	go l.reader()
	go l.processMessages()
}

// IsClosing returns whether or not we're currently closing.
func (l *Conn) IsClosing() bool {
	return atomic.LoadUint32(&l.closing) == 1
}

// signalClosing closes chanClosing, once.
func (l *Conn) signalClosing() {
	l.closingOnce.Do(func() {
		if l.chanClosing != nil {
			close(l.chanClosing)
		}
	})
}

// setClosing sets the closing value to true
func (l *Conn) setClosing() bool {
	return atomic.CompareAndSwapUint32(&l.closing, 0, 1)
}

// Close closes the connection.
func (l *Conn) Close() (err error) {
	// Release processMessages if it waits for room in the queue of a stalled
	// request. This must happen before messageMutex: reader can hold it while
	// it waits for processMessages.
	l.signalClosing()

	l.messageMutex.Lock()
	defer l.messageMutex.Unlock()

	if l.setClosing() {
		l.Debug.Printf("Sending quit message and waiting for confirmation")
		l.chanMessage <- &messagePacket{Op: MessageQuit}

		timeoutCtx := context.Background()
		if l.getTimeout() > 0 {
			var cancelFunc context.CancelFunc
			timeoutCtx, cancelFunc = context.WithTimeout(timeoutCtx, time.Duration(l.getTimeout()))
			defer cancelFunc()
		}
		select {
		case <-l.chanConfirm:
			// Confirmation was received.
		case <-timeoutCtx.Done():
			// The timeout was reached before confirmation was received.
		}

		close(l.chanMessage)

		l.Debug.Printf("Closing network connection")
		err = l.conn.Close()
		l.wgClose.Done()
	}
	l.wgClose.Wait()

	return err
}

// SetTimeout sets the time after a request is sent that a MessageTimeout triggers
func (l *Conn) SetTimeout(timeout time.Duration) {
	atomic.StoreInt64(&l.requestTimeout, int64(timeout))
}

func (l *Conn) getTimeout() int64 {
	return atomic.LoadInt64(&l.requestTimeout)
}

// Returns the next available messageID
func (l *Conn) nextMessageID() int64 {
	if messageID, ok := <-l.chanMessageID; ok {
		return messageID
	}
	return 0
}

// GetLastError returns the last recorded error from goroutines like processMessages and reader.
// Only the last recorded error will be returned.
func (l *Conn) GetLastError() error {
	l.errMutex.Lock()
	defer l.errMutex.Unlock()
	return l.err
}

// setError records the connection's last error. The background goroutines that
// call it (processMessages, reader, the per-request timeout helper and the
// SearchAsync worker) run concurrently with callers of GetLastError, so the
// write must take the mutex the getter reads under.
func (l *Conn) setError(err error) {
	l.errMutex.Lock()
	defer l.errMutex.Unlock()
	l.err = err
}

// StartTLS sends the command to start a TLS session and then creates a new TLS Client
func (l *Conn) StartTLS(config *tls.Config) error {
	if l.isTLS {
		return NewError(ErrorNetwork, errors.New("ldap: already encrypted"))
	}

	packet := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Request")
	packet.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, l.nextMessageID(), "MessageID"))
	request := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ApplicationExtendedRequest, nil, "Start TLS")
	request.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, "1.3.6.1.4.1.1466.20037", "TLS Extended Command"))
	packet.AppendChild(request)
	l.Debug.PrintPacket(packet)

	msgCtx, err := l.sendMessageWithFlags(packet, startTLS)
	if err != nil {
		return err
	}
	defer l.finishMessage(msgCtx)

	l.Debug.Printf("%d: waiting for response", msgCtx.id)

	packetResponse, ok := <-msgCtx.responses
	if !ok {
		return NewError(ErrorNetwork, errors.New("ldap: response channel closed"))
	}
	packet, err = packetResponse.ReadPacket()
	l.Debug.Printf("%d: got response %p", msgCtx.id, packet)
	if err != nil {
		return err
	}

	if l.Debug {
		if err := addLDAPDescriptions(packet); err != nil {
			l.Close()
			return err
		}
		l.Debug.PrintPacket(packet)
	}

	if err := GetLDAPError(packet); err == nil {
		conn := tls.Client(l.conn, config)

		if connErr := conn.Handshake(); connErr != nil {
			l.Close()
			return NewError(ErrorNetwork, fmt.Errorf("TLS handshake failed (%v)", connErr))
		}

		l.isTLS = true
		l.conn = conn
	} else {
		return err
	}
	go l.reader()

	return nil
}

// TLSConnectionState returns the client's TLS connection state.
// The return values are their zero values if StartTLS did
// not succeed.
func (l *Conn) TLSConnectionState() (state tls.ConnectionState, ok bool) {
	tc, ok := l.conn.(*tls.Conn)
	if !ok {
		return
	}
	return tc.ConnectionState(), true
}

func (l *Conn) sendMessage(packet *ber.Packet) (*messageContext, error) {
	return l.sendMessageWithFlags(packet, 0)
}

func (l *Conn) sendMessageWithFlags(packet *ber.Packet, flags sendMessageFlags) (*messageContext, error) {
	if l.IsClosing() {
		return nil, NewError(ErrorNetwork, errors.New("ldap: connection closed"))
	}
	messageID, err := packetInt64At(packet, 0)
	if err != nil {
		// The packet is built by this package, so a malformed one is our bug,
		// not a network failure: return the malformed-packet error as-is
		// instead of nesting it inside ErrorNetwork.
		return nil, err
	}
	l.messageMutex.Lock()
	l.Debug.Printf("flags&startTLS = %d", flags&startTLS)
	if l.isStartingTLS {
		l.messageMutex.Unlock()
		return nil, NewError(ErrorNetwork, errors.New("ldap: connection is in startls phase"))
	}
	if flags&startTLS != 0 {
		if l.outstandingRequests != 0 {
			l.messageMutex.Unlock()
			return nil, NewError(ErrorNetwork, errors.New("ldap: cannot StartTLS with outstanding requests"))
		}
		l.isStartingTLS = true
	}
	l.outstandingRequests++

	l.messageMutex.Unlock()

	message := &messagePacket{
		Op:        MessageRequest,
		MessageID: messageID,
		Packet:    packet,
		Context:   newMessageContext(messageID, l.chanClosing),
	}
	if !l.sendProcessMessage(message) {
		// processMessages never saw this context: stop its forwarder
		message.Context.closeResponses()
		if l.IsClosing() {
			return nil, NewError(ErrorNetwork, errors.New("ldap: connection closed"))
		}
		return nil, NewError(ErrorNetwork, errors.New("ldap: could not send message for unknown reason"))
	}
	return message.Context, nil
}

func (l *Conn) finishMessage(msgCtx *messageContext) {
	close(msgCtx.done)

	if l.IsClosing() {
		return
	}

	l.messageMutex.Lock()
	l.outstandingRequests--
	if l.isStartingTLS {
		l.isStartingTLS = false
	}
	l.messageMutex.Unlock()

	message := &messagePacket{
		Op:        MessageFinish,
		MessageID: msgCtx.id,
	}
	l.sendProcessMessage(message)
}

func (l *Conn) sendProcessMessage(message *messagePacket) bool {
	l.messageMutex.Lock()
	defer l.messageMutex.Unlock()
	if l.IsClosing() {
		return false
	}
	l.chanMessage <- message
	return true
}

func (l *Conn) processMessages() {
	defer func() {
		if err := recover(); err != nil {
			l.setError(fmt.Errorf("ldap: recovered panic in processMessages: %v", err))
		}
		for messageID, msgCtx := range l.messageContexts {
			// If we are closing due to an error, inform anyone who
			// is waiting about the error.
			if l.IsClosing() && l.closeErr.Load() != nil {
				msgCtx.sendLastResponse(&PacketResponse{Error: l.closeErr.Load().(error)})
			}
			l.Debug.Printf("Closing channel for MessageID %d", messageID)
			msgCtx.closeResponses()
			delete(l.messageContexts, messageID)
		}
		close(l.chanMessageID)
		close(l.chanConfirm)
	}()

	var messageID int64 = 1
	for {
		select {
		case l.chanMessageID <- messageID:
			messageID++
		case message := <-l.chanMessage:
			switch message.Op {
			case MessageQuit:
				l.Debug.Printf("Shutting down - quit message received")
				return
			case MessageRequest:
				// Add to message list and write to network
				l.Debug.Printf("Sending message %d", message.MessageID)

				buf := message.Packet.Bytes()
				_, err := l.conn.Write(buf)
				if err != nil {
					l.Debug.Printf("Error Sending Message: %s", err.Error())
					message.Context.sendLastResponse(&PacketResponse{Error: fmt.Errorf("unable to send request: %s", err)})
					message.Context.closeResponses()
					break
				}

				// Only add to messageContexts if we were able to
				// successfully write the message.
				l.messageContexts[message.MessageID] = message.Context

				// Add timeout if defined
				requestTimeout := l.getTimeout()
				if requestTimeout > 0 {
					go func() {
						timer := time.NewTimer(time.Duration(requestTimeout))
						defer func() {
							if err := recover(); err != nil {
								l.setError(fmt.Errorf("ldap: recovered panic in RequestTimeout: %v", err))
							}

							timer.Stop()
						}()

						select {
						case <-timer.C:
							message.Context.expire()
							timeoutMessage := &messagePacket{
								Op:        MessageTimeout,
								MessageID: message.MessageID,
							}
							l.sendProcessMessage(timeoutMessage)
						case <-message.Context.done:
						}
					}()
				}
			case MessageResponse:
				l.Debug.Printf("Receiving message %d", message.MessageID)
				if msgCtx, ok := l.messageContexts[message.MessageID]; ok {
					msgCtx.sendResponse(&PacketResponse{message.Packet, nil})
				} else {
					l.setError(fmt.Errorf("ldap: received unexpected message %d, %v", message.MessageID, l.IsClosing()))
					l.Debug.PrintPacket(message.Packet)
				}
			case MessageTimeout:
				// Handle the timeout by closing the channel
				// All reads will return immediately
				if msgCtx, ok := l.messageContexts[message.MessageID]; ok {
					l.Debug.Printf("Receiving message timeout for %d", message.MessageID)
					msgCtx.sendLastResponse(&PacketResponse{message.Packet, NewError(ErrorNetwork, errors.New("ldap: connection timed out"))})
					delete(l.messageContexts, message.MessageID)
					msgCtx.closeResponses()
				}
			case MessageFinish:
				l.Debug.Printf("Finished message %d", message.MessageID)
				if msgCtx, ok := l.messageContexts[message.MessageID]; ok {
					delete(l.messageContexts, message.MessageID)
					msgCtx.closeResponses()
				}
			}
		}
	}
}

func (l *Conn) reader() {
	cleanstop := false
	defer func() {
		if err := recover(); err != nil {
			l.setError(fmt.Errorf("ldap: recovered panic in reader: %v", err))
		}
		if !cleanstop {
			l.Close()
		}
	}()

	bufConn := bufio.NewReader(l.conn)
	for {
		if cleanstop {
			l.Debug.Printf("reader clean stopping (without closing the connection)")
			return
		}
		packet, err := ber.ReadPacket(bufConn)
		if err != nil {
			// A read error is expected here if we are closing the connection...
			if !l.IsClosing() {
				l.closeErr.Store(fmt.Errorf("unable to read LDAP response packet: %s", err))
				l.Debug.Printf("reader error: %s", err)
			}
			return
		}
		if err := addLDAPDescriptions(packet); err != nil {
			l.Debug.Printf("descriptions error: %s", err)
		}
		messageID, err := packetInt64At(packet, 0)
		if err != nil {
			l.Debug.Printf("Received bad ldap packet: %s", err)
			continue
		}
		l.messageMutex.Lock()
		if l.isStartingTLS {
			cleanstop = true
		}
		l.messageMutex.Unlock()
		message := &messagePacket{
			Op:        MessageResponse,
			MessageID: messageID,
			Packet:    packet,
		}
		if !l.sendProcessMessage(message) {
			return
		}
	}
}

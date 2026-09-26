package transport

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/shuvokhan4248/our-network/internal/protocol"
)

func TestTLSExchange(t *testing.T) {
	serverConfig, clientConfig := testTLSConfigs(t)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	serverDone := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer connection.Close()
		serverDone <- ServeConnection(connection, []byte("hello from server"))
	}()

	response, err := Exchange(listener.Addr().String(), clientConfig, []byte("hello from client"))
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "hello from server" {
		t.Fatalf("got %q, want %q", response, "hello from server")
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestSessionHeartbeat(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	serverDone := make(chan error, 1)
	go func() {
		serverDone <- ServeConnection(server, nil)
	}()

	if err := NewSession(client).Heartbeat(); err != nil {
		t.Fatal(err)
	}
	if err := NewSession(client).Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestSessionPreservesCoalescedFrames(t *testing.T) {
	first, err := protocol.EncodeMessage(protocol.NewMessage(protocol.MessageTypeData, []byte("first")))
	if err != nil {
		t.Fatal(err)
	}
	firstFrame, err := protocol.EncodeFrame(first)
	if err != nil {
		t.Fatal(err)
	}
	second, err := protocol.EncodeMessage(protocol.NewMessage(protocol.MessageTypeData, []byte("second")))
	if err != nil {
		t.Fatal(err)
	}
	secondFrame, err := protocol.EncodeFrame(second)
	if err != nil {
		t.Fatal(err)
	}

	connection := &bufferedTestConn{reader: bytes.NewReader(append(firstFrame, secondFrame...))}
	session := NewSession(connection)
	gotFirst, err := session.Receive()
	if err != nil {
		t.Fatal(err)
	}
	gotSecond, err := session.Receive()
	if err != nil {
		t.Fatal(err)
	}
	if string(gotFirst.Payload) != "first" || string(gotSecond.Payload) != "second" {
		t.Fatalf("got %q and %q, want first and second", gotFirst.Payload, gotSecond.Payload)
	}
}

type bufferedTestConn struct {
	reader *bytes.Reader
}

func (connection *bufferedTestConn) Read(data []byte) (int, error) {
	return connection.reader.Read(data)
}

func (connection *bufferedTestConn) Write(data []byte) (int, error) {
	return len(data), nil
}

func (connection *bufferedTestConn) Close() error {
	return nil
}

func (connection *bufferedTestConn) LocalAddr() net.Addr {
	return testAddr("local")
}

func (connection *bufferedTestConn) RemoteAddr() net.Addr {
	return testAddr("remote")
}

func (connection *bufferedTestConn) SetDeadline(time.Time) error {
	return nil
}

func (connection *bufferedTestConn) SetReadDeadline(time.Time) error {
	return nil
}

func (connection *bufferedTestConn) SetWriteDeadline(time.Time) error {
	return nil
}

type testAddr string

func (address testAddr) Network() string {
	return "test"
}

func (address testAddr) String() string {
	return string(address)
}

func TestReadFrameClosedBeforeComplete(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()

	result := make(chan error, 1)
	go func() {
		_, err := readFrame(server)
		result <- err
	}()

	if _, err := client.Write([]byte{0, 0}); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}

	if err := <-result; !errors.Is(err, ErrConnectionClosed) {
		t.Fatalf("got %v, want ErrConnectionClosed", err)
	}
}

func TestReadFrameRejectsOversizedHeader(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	result := make(chan error, 1)
	go func() {
		_, err := readFrame(server)
		result <- err
	}()

	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, protocol.MaxFrameSize+1)
	if _, err := client.Write(header); err != nil {
		t.Fatal(err)
	}

	if err := <-result; !errors.Is(err, protocol.ErrFrameTooLarge) {
		t.Fatalf("got %v, want ErrFrameTooLarge", err)
	}
}

func TestExchangeRejectsInvalidTLSConfig(t *testing.T) {
	_, err := Exchange("127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS12}, []byte("message"))
	if !errors.Is(err, ErrTLSConfig) {
		t.Fatalf("got %v, want ErrTLSConfig", err)
	}
}

func testTLSConfigs(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatal(err)
	}
	certificateTemplate := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, certificateTemplate, certificateTemplate, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	certificate, err := tls.X509KeyPair(certificatePEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certificatePEM) {
		t.Fatal("failed to add test certificate to pool")
	}
	return &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13}, &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS13,
		ServerName: "localhost",
	}
}

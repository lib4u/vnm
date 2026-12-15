package proxyexit

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// clientHello returns the first flight a real TLS client sends for name.
func clientHello(t *testing.T, name string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		// Without a name the client must be told not to verify, or it sends
		// nothing; with an address it sends no server_name.
		c := tls.Client(client, &tls.Config{ServerName: name, InsecureSkipVerify: name == "", NextProtos: []string{"h2", "http/1.1"}})
		_ = c.Handshake()
		client.Close()
	}()
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	hdr := make([]byte, recordHeader)
	if _, err := io.ReadFull(server, hdr); err != nil {
		t.Fatalf("read record header: %v", err)
	}
	body := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
	if _, err := io.ReadFull(server, body); err != nil {
		t.Fatalf("read record: %v", err)
	}
	return append(hdr, body...)
}

// split cuts a single-record ClientHello into two records at the given offset
// of its handshake message, as a client is free to.
func split(hello []byte, at int) []byte {
	msg := hello[recordHeader:]
	record := func(part []byte) []byte {
		h := []byte{recordHandshake, hello[1], hello[2], 0, 0}
		binary.BigEndian.PutUint16(h[3:], uint16(len(part)))
		return append(h, part...)
	}
	return append(record(msg[:at]), record(msg[at:])...)
}

// trickle feeds data a few bytes at a time, as a slow link would.
type trickle struct {
	data []byte
	step int
}

func (t *trickle) Read(p []byte) (int, error) {
	if len(t.data) == 0 {
		return 0, io.EOF
	}
	n := min(t.step, len(p), len(t.data))
	copy(p, t.data[:n])
	t.data = t.data[n:]
	return n, nil
}

func reader(data []byte, step int) *bufio.Reader {
	return bufio.NewReaderSize(&trickle{data: data, step: step}, maxHello+recordHeader)
}

func TestSniffServerName(t *testing.T) {
	hello := clientHello(t, "Gemini.Google.com")
	tests := []struct {
		name string
		data []byte
		step int
	}{
		{"one record", hello, len(hello)},
		{"one record, a byte at a time", hello, 1},
		{"two records", split(hello, 40), 7},
		{"header in the second record", split(hello, 2), 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := reader(tt.data, tt.step)
			if got := sniff(r); got != "gemini.google.com" {
				t.Fatalf("sniff = %q, want the lowercased server name", got)
			}
			// What was read stays buffered and is relayed as it came.
			rest, _ := io.ReadAll(r)
			if !bytes.Equal(rest, tt.data) {
				t.Fatalf("relayed %d bytes, want the %d the client sent, unchanged", len(rest), len(tt.data))
			}
		})
	}
}

func TestSniffWithoutAName(t *testing.T) {
	hello := clientHello(t, "") // no server_name extension
	ipHello := clientHello(t, "203.0.113.80")
	truncated := clientHello(t, "gemini.google.com")
	truncated = truncated[:len(truncated)-10]
	huge := []byte{recordHandshake, 3, 1, 0xff, 0xff}
	for name, data := range map[string][]byte{
		"no server name":    hello,
		"an address":        ipHello,
		"cut off":           truncated,
		"oversized record":  huge,
		"not TLS, not HTTP": []byte("SSH-2.0-OpenSSH_9.6\r\n"),
		"empty":             nil,
	} {
		t.Run(name, func(t *testing.T) {
			if got := sniff(reader(data, 5)); got != "" {
				t.Fatalf("sniff = %q, want no name", got)
			}
		})
	}
}

func TestSniffHTTPHost(t *testing.T) {
	tests := map[string]string{
		"GET / HTTP/1.1\r\nHost: Gemini.Google.com\r\nAccept: */*\r\n\r\n":    "gemini.google.com",
		"POST /x HTTP/1.1\r\nUser-Agent: a\r\nhost: labs.google:8080\r\n\r\n": "labs.google",
		"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n":                               "",
		"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n":                           "",
		"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n":                    "",
		"GET / FTP/1.0\r\nHost: gemini.google.com\r\n\r\n":                    "",
	}
	for req, want := range tests {
		if got := sniff(reader([]byte(req), 3)); got != want {
			t.Errorf("sniff(%q) = %q, want %q", req, got, want)
		}
	}
}

// A client whose protocol makes the server speak first sends nothing the
// relay could wait for: it must give up at once, not at its timeout.
func TestSniffGivesUpOnAnythingButARequest(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	go func() { _, _ = client.Write([]byte("EHLO")) }()
	done := make(chan string)
	go func() { done <- sniff(bufio.NewReader(server)) }()
	select {
	case got := <-done:
		if got != "" {
			t.Fatalf("sniff = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sniff waited for a request head that never comes")
	}
}

// The name goes into the CONNECT line: nothing but a domain passes.
func TestValidNameRefusesInjection(t *testing.T) {
	for _, bad := range []string{
		"gemini.google.com\r\nX-Injected: 1",
		"gemini.google.com HTTP/1.1",
		"gemini.google.com:443",
		"gemini google.com",
		"localhost",
		"-bad.example.com",
		strings.Repeat("a", 64) + ".com",
		"",
	} {
		if got := validName(bad); got != "" {
			t.Errorf("validName(%q) = %q, want refused", bad, got)
		}
	}
	if got := validName("Gemini.Google.COM."); got != "gemini.google.com" {
		t.Errorf("validName = %q, want the normal form", got)
	}
}

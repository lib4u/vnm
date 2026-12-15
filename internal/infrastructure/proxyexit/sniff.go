package proxyexit

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"strings"

	"github.com/lib4u/vnm/internal/domain/policy"
)

// Limits of what is read from a client before it is relayed.
const (
	// maxHello caps the TLS records a ClientHello may span. A post-quantum
	// key share makes one about 1.8 KB; 16 KB is the largest record.
	maxHello = 32 << 10
	// maxHTTPHead caps a plain HTTP request head.
	maxHTTPHead = 8 << 10
	// recordHeader is the length of a TLS record header.
	recordHeader = 5
)

// TLS constants of RFC 8446.
const (
	recordHandshake    = 0x16
	handshakeHello     = 0x01
	extensionSNI       = 0x0000
	serverNameHostName = 0x00
)

// sniff peeks at what the client sent first and returns the destination's
// name: the server name of a TLS ClientHello or the Host of a plain HTTP
// request; "" when there is none, or it is not a valid domain. Everything it
// reads stays buffered in r and is relayed as it came.
func sniff(r *bufio.Reader) string {
	head, err := r.Peek(1)
	if err != nil {
		return ""
	}
	if head[0] == recordHandshake {
		return helloServerName(r)
	}
	return httpHost(r)
}

// helloServerName peeks at the TLS records of a ClientHello and returns its
// server name.
func helloServerName(r *bufio.Reader) string {
	var hello []byte
	offset := 0
	for {
		hdr, err := r.Peek(offset + recordHeader)
		if err != nil || hdr[offset] != recordHandshake {
			return ""
		}
		length := int(binary.BigEndian.Uint16(hdr[offset+3:]))
		end := offset + recordHeader + length
		if end > maxHello {
			return ""
		}
		record, err := r.Peek(end)
		if err != nil {
			return ""
		}
		hello = append(hello, record[offset+recordHeader:end]...)
		offset = end
		if len(hello) < 4 {
			continue
		}
		if hello[0] != handshakeHello {
			return ""
		}
		need := 4 + (int(hello[1])<<16 | int(hello[2])<<8 | int(hello[3]))
		if need > maxHello {
			return ""
		}
		if len(hello) >= need {
			return validName(parseServerName(hello[4:need]))
		}
	}
}

// parseServerName returns the host name of the server_name extension of a
// ClientHello body, or "" when it has none or the body is malformed.
func parseServerName(b []byte) string {
	c := cursor(b)
	// legacy_version, random, legacy_session_id, cipher_suites,
	// legacy_compression_methods.
	if !c.skip(2+32) || !c.skipVector(1) || !c.skipVector(2) || !c.skipVector(1) {
		return ""
	}
	exts, ok := c.vector(2)
	if !ok {
		return ""
	}
	for len(exts) > 0 {
		typ, ok1 := exts.uint16()
		data, ok2 := exts.vector(2)
		if !ok1 || !ok2 {
			return ""
		}
		if typ != extensionSNI {
			continue
		}
		list, ok := data.vector(2)
		if !ok {
			return ""
		}
		for len(list) > 0 {
			nameType, ok1 := list.uint8()
			name, ok2 := list.vector(2)
			if !ok1 || !ok2 {
				return ""
			}
			if nameType == serverNameHostName {
				return string(name)
			}
		}
		return ""
	}
	return ""
}

// httpMethods are the request methods a plain HTTP request head starts with.
var httpMethods = []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "TRACE "}

// httpHost peeks at a plain HTTP request head and returns its Host, without
// the port. Anything that does not start like a request is given up on at
// once: a protocol whose server speaks first must not wait for a head that
// never comes.
func httpHost(r *bufio.Reader) string {
	head, ok := peekHead(r)
	if !ok {
		return ""
	}
	lines := strings.Split(string(head), "\r\n")
	if !strings.Contains(lines[0], " HTTP/1.") {
		return ""
	}
	for _, line := range lines[1:] {
		key, value, found := strings.Cut(line, ":")
		if !found || !strings.EqualFold(strings.TrimSpace(key), "host") {
			continue
		}
		host := strings.TrimSpace(value)
		if h, _, ok := cutPort(host); ok {
			host = h
		}
		return validName(host)
	}
	return ""
}

// peekHead peeks until the end of a request head, at most maxHTTPHead bytes,
// taking whatever arrives: a short request must not wait for more. It stops
// as soon as what arrived cannot be the start of a request.
func peekHead(r *bufio.Reader) ([]byte, bool) {
	for n := 1; ; n = r.Buffered() + 1 {
		_, err := r.Peek(n)
		buf, _ := r.Peek(r.Buffered())
		if !requestStart(buf) {
			return nil, false
		}
		if i := bytes.Index(buf, []byte("\r\n\r\n")); i >= 0 {
			return buf[:i], true
		}
		if err != nil || len(buf) >= maxHTTPHead {
			return nil, false
		}
	}
}

// requestStart reports whether buf can be the start of a request head: it
// begins with a method, or with the beginning of one.
func requestStart(buf []byte) bool {
	for _, m := range httpMethods {
		n := min(len(buf), len(m))
		if string(buf[:n]) == m[:n] {
			return true
		}
	}
	return false
}

// cutPort splits "host:port"; an IPv6 literal in brackets is left alone.
func cutPort(hostport string) (host, port string, ok bool) {
	i := strings.LastIndexByte(hostport, ':')
	if i < 0 || strings.Contains(hostport[i:], "]") {
		return hostport, "", false
	}
	return hostport[:i], hostport[i+1:], true
}

// validName returns a destination name in the form it is asked for, or ""
// when it is not a domain: it goes into the CONNECT line, so nothing but the
// labels of a domain may pass — no spaces, line breaks or colons.
func validName(name string) string {
	name = policy.NormalizeDomain(name)
	if !strings.Contains(name, ".") || !policy.ValidDomain(name) {
		return ""
	}
	return name
}

// cursor reads a TLS structure front to back.
type cursor []byte

func (c *cursor) skip(n int) bool {
	if len(*c) < n {
		return false
	}
	*c = (*c)[n:]
	return true
}

func (c *cursor) uint8() (uint8, bool) {
	if len(*c) < 1 {
		return 0, false
	}
	v := (*c)[0]
	*c = (*c)[1:]
	return v, true
}

func (c *cursor) uint16() (uint16, bool) {
	if len(*c) < 2 {
		return 0, false
	}
	v := binary.BigEndian.Uint16(*c)
	*c = (*c)[2:]
	return v, true
}

// vector reads a vector whose length prefix takes lenBytes bytes.
func (c *cursor) vector(lenBytes int) (cursor, bool) {
	if len(*c) < lenBytes {
		return nil, false
	}
	n := 0
	for _, b := range (*c)[:lenBytes] {
		n = n<<8 | int(b)
	}
	*c = (*c)[lenBytes:]
	if len(*c) < n {
		return nil, false
	}
	v := (*c)[:n]
	*c = (*c)[n:]
	return v, true
}

func (c *cursor) skipVector(lenBytes int) bool {
	_, ok := c.vector(lenBytes)
	return ok
}

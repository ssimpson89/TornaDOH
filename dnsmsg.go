package main

// Minimal DNS wire-format helpers. tornadoh never needs to fully decode a
// message: DoH carries the same bytes a UDP client sends. These helpers only
// read enough to log names, validate replies, honour the client's UDP size,
// and build the few replies tornadoh answers itself.

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

const (
	headerLen = 12
	typeA     = 1
	typeAAAA  = 28
	typeOPT   = 41
	classINET = 1

	// maxUDPSize caps the UDP reply size we honour and advertise. 1232 is the
	// DNS Flag Day 2020 value: it avoids IP fragmentation on nearly any path.
	maxUDPSize = 1232
	maxMsgSize = 65535 // TCP length prefix is 16 bits

	rcodeFormErr  = 1
	rcodeServFail = 2
	rcodeNotImp   = 4
)

var (
	errShort   = errors.New("dns: message too short")
	errBadName = errors.New("dns: bad name encoding")
)

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }

func qdcount(m []byte) int { return int(be16(m[4:])) }
func ancount(m []byte) int { return int(be16(m[6:])) }
func nscount(m []byte) int { return int(be16(m[8:])) }
func arcount(m []byte) int { return int(be16(m[10:])) }

func setCounts(m []byte, qd, an, ns, ar int) {
	binary.BigEndian.PutUint16(m[4:], uint16(qd))
	binary.BigEndian.PutUint16(m[6:], uint16(an))
	binary.BigEndian.PutUint16(m[8:], uint16(ns))
	binary.BigEndian.PutUint16(m[10:], uint16(ar))
}

func rcode(m []byte) int  { return int(m[3] & 0x0F) }
func opcode(m []byte) int { return int(m[2]>>3) & 0x0F }

// skipName returns the offset just past the (possibly compressed) name at off.
func skipName(msg []byte, off int) (int, error) {
	for {
		if off >= len(msg) {
			return 0, errShort
		}
		l := int(msg[off])
		switch l & 0xC0 {
		case 0x00:
			if l == 0 {
				return off + 1, nil
			}
			off += 1 + l
		case 0xC0:
			if off+2 > len(msg) {
				return 0, errShort
			}
			return off + 2, nil
		default:
			return 0, errBadName
		}
	}
}

// appendLabel writes a label in presentation format: dots and backslashes
// escaped, non-printable bytes as \DDD. This keeps names safe to log.
func appendLabel(sb *strings.Builder, label []byte) {
	for _, b := range label {
		switch {
		case b == '.' || b == '\\':
			sb.WriteByte('\\')
			sb.WriteByte(b)
		case b < 0x21 || b > 0x7e:
			fmt.Fprintf(sb, "\\%03d", b)
		default:
			sb.WriteByte(b)
		}
	}
	sb.WriteByte('.')
}

// readName decodes the name at off, following compression pointers.
func readName(msg []byte, off int) (string, error) {
	var sb strings.Builder
	hops := 0
	for {
		if off >= len(msg) {
			return "", errShort
		}
		l := int(msg[off])
		switch l & 0xC0 {
		case 0x00:
			if l == 0 {
				if sb.Len() == 0 {
					return ".", nil
				}
				return sb.String(), nil
			}
			if off+1+l > len(msg) {
				return "", errShort
			}
			appendLabel(&sb, msg[off+1:off+1+l])
			off += 1 + l
		case 0xC0:
			if off+2 > len(msg) {
				return "", errShort
			}
			hops++
			if hops > 16 {
				return "", errBadName
			}
			off = int(be16(msg[off:]) & 0x3FFF)
		default:
			return "", errBadName
		}
	}
}

// skipRR returns the offset just past the resource record at off.
func skipRR(msg []byte, off int) (int, error) {
	off, err := skipName(msg, off)
	if err != nil {
		return 0, err
	}
	if off+10 > len(msg) {
		return 0, errShort
	}
	off += 10 + int(be16(msg[off+8:]))
	if off > len(msg) {
		return 0, errShort
	}
	return off, nil
}

type question struct {
	name   string
	qtype  uint16
	qclass uint16
	end    int // offset just past the first question
}

// parseQuestion reads the first question of a message.
func parseQuestion(msg []byte) (question, error) {
	if len(msg) < headerLen {
		return question{}, errShort
	}
	if qdcount(msg) < 1 {
		return question{}, errors.New("dns: no question")
	}
	name, err := readName(msg, headerLen)
	if err != nil {
		return question{}, err
	}
	end, err := skipName(msg, headerLen)
	if err != nil {
		return question{}, err
	}
	if end+4 > len(msg) {
		return question{}, errShort
	}
	return question{name: name, qtype: be16(msg[end:]), qclass: be16(msg[end+2:]), end: end + 4}, nil
}

// findOPT reports whether msg carries an EDNS0 OPT record and, if so, the
// UDP payload size it advertises.
func findOPT(msg []byte) (size int, ok bool) {
	if len(msg) < headerLen {
		return 0, false
	}
	off := headerLen
	var err error
	for i := 0; i < qdcount(msg); i++ {
		if off, err = skipName(msg, off); err != nil {
			return 0, false
		}
		off += 4
	}
	for i := 0; i < ancount(msg)+nscount(msg); i++ {
		if off, err = skipRR(msg, off); err != nil {
			return 0, false
		}
	}
	for i := 0; i < arcount(msg); i++ {
		start, err := skipName(msg, off)
		if err != nil || start+10 > len(msg) {
			return 0, false
		}
		if be16(msg[start:]) == typeOPT {
			return int(be16(msg[start+2:])), true
		}
		if off, err = skipRR(msg, off); err != nil {
			return 0, false
		}
	}
	return 0, false
}

// udpSize returns the largest UDP reply to send this client: its EDNS buffer
// size (capped at maxUDPSize) if it sent OPT, otherwise the classic 512.
func udpSize(q []byte) int {
	size, ok := findOPT(q)
	switch {
	case !ok || size < 512:
		return 512
	case size > maxUDPSize:
		return maxUDPSize
	}
	return size
}

// optRR is the OPT record for replies tornadoh builds itself: our UDP size,
// extended RCODE 0, version 0, DO clear, no options.
func optRR() []byte {
	return []byte{0, 0, typeOPT, maxUDPSize >> 8, maxUDPSize & 0xFF, 0, 0, 0, 0, 0, 0}
}

// addOPT appends an OPT record to a header+question reply if the query used
// EDNS (RFC 6891 6.1.1: an EDNS-aware responder includes OPT in its reply).
func addOPT(out, q []byte) []byte {
	if _, ok := findOPT(q); ok {
		out = append(out, optRR()...)
		binary.BigEndian.PutUint16(out[10:], 1)
	}
	return out
}

// truncate returns a header+question copy of ans with the TC bit set, which
// tells the client to retry over TCP.
func truncate(ans, q []byte) []byte {
	end, qd := headerLen, 0
	if aq, err := parseQuestion(ans); err == nil {
		end, qd = aq.end, 1
	}
	out := append([]byte(nil), ans[:end]...)
	setCounts(out, qd, 0, 0, 0)
	out[2] |= 0x02 // TC
	return addOPT(out, q)
}

// errorReply builds a reply to q with the given rcode (SERVFAIL, NOTIMP...).
// If the question can't be read it answers FORMERR with no question.
func errorReply(q []byte, rc int) []byte {
	end, qd := headerLen, 0
	if qq, err := parseQuestion(q); err == nil {
		end, qd = qq.end, 1
	} else {
		rc = rcodeFormErr
	}
	out := append([]byte(nil), q[:end]...)
	setCounts(out, qd, 0, 0, 0)
	out[2] = 0x80 | (q[2] & 0x79) // QR, keep opcode and RD
	out[3] = 0x80 | byte(rc)      // RA + rcode
	return addOPT(out, q)
}

// checkResponse rejects anything that isn't a DNS reply to query q, so a
// proxy or captive portal answering HTTP 200 can't feed garbage to clients.
// DNS-level errors (NXDOMAIN, SERVFAIL, REFUSED) are valid replies.
func checkResponse(q, ans []byte) error {
	if len(q) < headerLen || len(ans) < headerLen {
		return errShort
	}
	if ans[2]&0x80 == 0 {
		return errors.New("dns: reply is not a response")
	}
	if opcode(ans) != opcode(q) {
		return errors.New("dns: reply opcode does not match")
	}
	qq, err := parseQuestion(q)
	if err != nil {
		return err
	}
	aq, err := parseQuestion(ans)
	if err != nil {
		return fmt.Errorf("dns: reply question: %w", err)
	}
	if aq.qtype != qq.qtype || aq.qclass != qq.qclass || !strings.EqualFold(aq.name, qq.name) {
		return fmt.Errorf("dns: reply is for %s %s, asked %s %s",
			aq.name, typeName(aq.qtype), qq.name, typeName(qq.qtype))
	}
	return nil
}

// buildQuery makes a simple recursive query (used by check and the probe).
func buildQuery(name string, qtype uint16) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	msg := make([]byte, headerLen, headerLen+len(name)+6)
	if _, err := rand.Read(msg[0:2]); err != nil {
		return nil, err
	}
	msg[2] = 0x01 // RD
	setCounts(msg, 1, 0, 0, 0)
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			if len(label) == 0 || len(label) > 63 {
				return nil, fmt.Errorf("invalid name %q", name)
			}
			msg = append(msg, byte(len(label)))
			msg = append(msg, label...)
		}
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, qtype)
	msg = binary.BigEndian.AppendUint16(msg, classINET)
	return msg, nil
}

// answerIPs extracts A/AAAA addresses from the answer section.
func answerIPs(msg []byte) []net.IP {
	q, err := parseQuestion(msg)
	if err != nil {
		return nil
	}
	off := q.end
	var ips []net.IP
	for i := 0; i < ancount(msg); i++ {
		start, err := skipName(msg, off)
		if err != nil || start+10 > len(msg) {
			return ips
		}
		t, rdlen := be16(msg[start:]), int(be16(msg[start+8:]))
		rd := start + 10
		if rd+rdlen > len(msg) {
			return ips
		}
		if (t == typeA && rdlen == 4) || (t == typeAAAA && rdlen == 16) {
			ips = append(ips, net.IP(append([]byte(nil), msg[rd:rd+rdlen]...)))
		}
		off = rd + rdlen
	}
	return ips
}

var typeNames = map[uint16]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
	28: "AAAA", 33: "SRV", 35: "NAPTR", 41: "OPT", 43: "DS", 46: "RRSIG",
	48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY", 257: "CAA",
}

func typeName(t uint16) string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return fmt.Sprintf("TYPE%d", t)
}

var rcodeNames = []string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"}

func rcodeName(rc int) string {
	if rc < len(rcodeNames) {
		return rcodeNames[rc]
	}
	return fmt.Sprintf("RCODE%d", rc)
}

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"
)

type server struct {
	res     *resolver
	verbose bool
	sem     chan struct{} // in-flight queries
	conns   chan struct{} // open TCP connections
	failLog limitedLog
}

func newServer(res *resolver, verbose bool) *server {
	return &server{
		res:     res,
		verbose: verbose,
		sem:     make(chan struct{}, 512),
		conns:   make(chan struct{}, 256),
	}
}

// handle returns the reply for q, or nil to send nothing.
func (s *server) handle(q []byte, proto string, from net.Addr) []byte {
	if len(q) < headerLen || q[2]&0x80 != 0 { // too short, or a response: ignore
		return nil
	}
	qq, err := parseQuestion(q)
	if err != nil {
		return errorReply(q, rcodeFormErr)
	}
	if op := opcode(q); op != 0 { // NOTIFY, UPDATE, ...: not ours to forward
		if s.verbose {
			log.Printf("%s %s opcode %d -> NOTIMP", proto, from, op)
		}
		return errorReply(q, rcodeNotImp)
	}
	start := time.Now()
	ans, via, err := s.res.resolve(q)
	if err != nil {
		msg := fmt.Sprintf("FAIL %s %s %s %s: %v", proto, from, qq.name, typeName(qq.qtype), err)
		if s.verbose {
			log.Print(msg)
		} else {
			s.failLog.print(msg)
		}
		return errorReply(q, rcodeServFail)
	}
	if s.verbose {
		log.Printf("%s %s %s %s -> %s via %s (%dms)", proto, from, qq.name, typeName(qq.qtype),
			rcodeName(rcode(ans)), via, time.Since(start).Milliseconds())
	}
	return ans
}

func (s *server) serveUDP(pc net.PacketConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("udp read: %v", err)
			time.Sleep(50 * time.Millisecond) // don't spin on a persistent error
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		select {
		case s.sem <- struct{}{}:
			go func() {
				defer func() { <-s.sem }()
				s.replyUDP(pc, addr, q)
			}()
		default:
			// Overloaded: answer SERVFAIL now rather than stall the read loop.
			if n >= headerLen && q[2]&0x80 == 0 {
				pc.WriteTo(errorReply(q, rcodeServFail), addr)
			}
		}
	}
}

func (s *server) replyUDP(pc net.PacketConn, addr net.Addr, q []byte) {
	ans := s.handle(q, "udp", addr)
	if ans == nil {
		return
	}
	if len(ans) > udpSize(q) {
		ans = truncate(ans, q)
	}
	if _, err := pc.WriteTo(ans, addr); err != nil && s.verbose {
		log.Printf("udp write %s: %v", addr, err)
	}
}

func (s *server) serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("tcp accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case s.conns <- struct{}{}:
			go func() {
				defer func() { <-s.conns }()
				s.serveTCPConn(c)
			}()
		default:
			c.Close() // too many open connections
		}
	}
}

// serveTCPConn handles length-prefixed queries (RFC 1035 4.2.2) in order
// until the client closes or goes idle.
func (s *server) serveTCPConn(c net.Conn) {
	defer c.Close()
	var lb [2]byte
	for {
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		l := int(binary.BigEndian.Uint16(lb[:]))
		if l < headerLen {
			return
		}
		q := make([]byte, l)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		s.sem <- struct{}{}
		ans := s.handle(q, "tcp", c.RemoteAddr())
		<-s.sem
		if ans == nil {
			continue
		}
		out := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(ans)), uint16(len(ans)))
		out = append(out, ans...)
		c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Write(out); err != nil {
			return
		}
	}
}

// limitedLog prints at most one line per second and counts the rest, so an
// upstream outage doesn't flood the log with one line per query.
type limitedLog struct {
	mu         sync.Mutex
	last       time.Time
	suppressed int
}

func (l *limitedLog) print(msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.last) < time.Second {
		l.suppressed++
		return
	}
	if l.suppressed > 0 {
		msg += fmt.Sprintf(" (+%d similar suppressed)", l.suppressed)
	}
	log.Print(msg)
	l.last, l.suppressed = now, 0
}

package dnsproxy

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// A minimal DNS wire-format reader: the header, the first question, and the
// A/AAAA records of the answer section. That is all the proxy needs; it
// forwards allowed queries and their answers byte for byte.

const (
	typeA    = 1
	typeAAAA = 28

	rcodeFormErr  = 1
	rcodeServFail = 2
	rcodeNXDomain = 3

	headerLen = 12
	maxPtrs   = 32 // compression pointers followed per name
)

var errMalformed = errors.New("malformed DNS message")

type question struct {
	name  string // lower case, no trailing dot ("." for the root)
	qtype uint16
	end   int // offset just past the question
}

// parseQuery checks a query and returns its ID and first question.
func parseQuery(msg []byte) (id uint16, q question, err error) {
	if len(msg) < headerLen {
		return 0, q, errMalformed
	}
	id = binary.BigEndian.Uint16(msg)
	if msg[2]&0x80 != 0 { // QR set: a response, not a query
		return id, q, errMalformed
	}
	if binary.BigEndian.Uint16(msg[4:]) != 1 { // QDCOUNT
		return id, q, errMalformed
	}
	name, off, err := readName(msg, headerLen)
	if err != nil || off+4 > len(msg) {
		return id, q, errMalformed
	}
	q = question{name: name, qtype: binary.BigEndian.Uint16(msg[off:]), end: off + 4}
	return id, q, nil
}

// readName decodes a possibly compressed name at off and returns the offset
// just past it in the original position.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	end := -1
	ptrs := 0
	total := 0
	for {
		if off >= len(msg) {
			return "", 0, errMalformed
		}
		n := int(msg[off])
		switch {
		case n == 0:
			if end < 0 {
				end = off + 1
			}
			name := strings.ToLower(strings.Join(labels, "."))
			if name == "" {
				name = "."
			}
			return name, end, nil
		case n&0xC0 == 0xC0:
			if off+1 >= len(msg) || ptrs >= maxPtrs {
				return "", 0, errMalformed
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
			ptrs++
		case n&0xC0 != 0:
			return "", 0, errMalformed
		default:
			if off+1+n > len(msg) {
				return "", 0, errMalformed
			}
			total += n + 1
			if total > 255 {
				return "", 0, errMalformed
			}
			labels = append(labels, string(msg[off+1:off+1+n]))
			off += 1 + n
		}
	}
}

// answerAddrs returns the A and AAAA addresses in a response's answer
// section, and its RCODE.
func answerAddrs(msg []byte) (addrs []netip.Addr, rcode int, err error) {
	if len(msg) < headerLen || msg[2]&0x80 == 0 {
		return nil, 0, errMalformed
	}
	rcode = int(msg[3] & 0x0F)
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := headerLen
	for i := 0; i < qd; i++ {
		_, o, err := readName(msg, off)
		if err != nil || o+4 > len(msg) {
			return nil, rcode, errMalformed
		}
		off = o + 4
	}
	for i := 0; i < an; i++ {
		_, o, err := readName(msg, off)
		if err != nil || o+10 > len(msg) {
			return nil, rcode, errMalformed
		}
		typ := binary.BigEndian.Uint16(msg[o:])
		rdlen := int(binary.BigEndian.Uint16(msg[o+8:]))
		rd := o + 10
		if rd+rdlen > len(msg) {
			return nil, rcode, errMalformed
		}
		switch {
		case typ == typeA && rdlen == 4:
			addrs = append(addrs, netip.AddrFrom4([4]byte(msg[rd:rd+4])))
		case typ == typeAAAA && rdlen == 16:
			addrs = append(addrs, netip.AddrFrom16([16]byte(msg[rd:rd+16])).Unmap())
		}
		off = rd + rdlen
	}
	return addrs, rcode, nil
}

// reply builds an answerless response to query with the given RCODE,
// echoing its ID, RD bit and question.
func reply(query []byte, q question, rcode int) []byte {
	if q.end == 0 || q.end > len(query) {
		// No usable question: header only.
		out := make([]byte, headerLen)
		if len(query) >= 2 {
			copy(out, query[:2])
		}
		out[2] = 0x80
		if len(query) >= 3 {
			out[2] |= query[2] & 0x01 // RD
		}
		out[3] = 0x80 | byte(rcode)
		return out
	}
	out := make([]byte, q.end)
	copy(out, query[:q.end])
	out[2] = 0x80 | query[2]&0x79 // QR, keep opcode and RD
	out[3] = 0x80 | byte(rcode)   // RA
	binary.BigEndian.PutUint16(out[4:], 1)
	binary.BigEndian.PutUint16(out[6:], 0)
	binary.BigEndian.PutUint16(out[8:], 0)
	binary.BigEndian.PutUint16(out[10:], 0)
	return out
}

func typeName(t uint16) string {
	switch t {
	case typeA:
		return "A"
	case typeAAAA:
		return "AAAA"
	case 5:
		return "CNAME"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 33:
		return "SRV"
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	case 255:
		return "ANY"
	}
	return "TYPE" + strconv.Itoa(int(t))
}

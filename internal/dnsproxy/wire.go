package dnsproxy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// A minimal DNS wire-format reader: the header, the first question, and the
// A/AAAA records of the answer section. That is all the proxy needs; it
// forwards allowed queries and their answers byte for byte.

const (
	typeA     = 1
	typeCNAME = 5
	typeAAAA  = 28

	rcodeFormErr  = 1
	rcodeServFail = 2
	rcodeNXDomain = 3
	rcodeNotImp   = 4

	headerLen = 12
	maxPtrs   = 32 // compression pointers followed per name
)

var (
	errMalformed = errors.New("malformed DNS message")
	errOpcode    = errors.New("not a standard query")
)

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
	// UPDATE and NOTIFY look like a query for a zone the policy may allow, but
	// would act on it with the host's address.
	if msg[2]&0x78 != 0 {
		return id, q, errOpcode
	}
	if binary.BigEndian.Uint16(msg[4:]) != 1 { // QDCOUNT
		return id, q, errMalformed
	}
	name, off, err := readName(msg, headerLen)
	if err != nil || off+4 > len(msg) || compressed(msg, headerLen) {
		return id, q, errMalformed
	}
	q = question{name: name, qtype: binary.BigEndian.Uint16(msg[off:]), end: off + 4}
	return id, q, nil
}

// compressed reports whether the name at off, which readName accepted, uses a
// compression pointer. No name comes before the first question, so there it
// can only point into the header or at bytes after the question. Those differ
// in our reply, and another parser may read them differently, so the name that
// was checked would not be the name that is seen.
func compressed(msg []byte, off int) bool {
	for msg[off] != 0 {
		if msg[off]&0xC0 != 0 {
			return true
		}
		off += 1 + int(msg[off])
	}
	return false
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
			labels = append(labels, label(msg[off+1:off+1+n]))
			off += 1 + n
		}
	}
}

// label returns a label in presentation format. A label may hold any byte,
// dots included: unescaped, the single label "x.example" followed by "com"
// would pass for a name below example.com.
func label(b []byte) string {
	plain := true
	for _, c := range b {
		if c <= ' ' || c >= 0x7F || c == '.' || c == '\\' {
			plain = false
			break
		}
	}
	if plain {
		return string(b)
	}
	var s strings.Builder
	for _, c := range b {
		if c <= ' ' || c >= 0x7F || c == '.' || c == '\\' {
			fmt.Fprintf(&s, "\\%03d", c)
		} else {
			s.WriteByte(c)
		}
	}
	return s.String()
}

// record is an A, AAAA or CNAME record.
type record struct {
	owner string
	addr  netip.Addr // A and AAAA
	cname string     // CNAME
}

// answersTo returns the addresses that a response gives for q: those of the
// name itself and of the aliases it points to. Records for other names are
// ignored, so an answer cannot open the firewall for something that was not
// asked.
func answersTo(msg []byte, q question) (addrs []netip.Addr, rcode int, err error) {
	recs, asked, rcode, err := parseResponse(msg)
	if err != nil {
		return nil, rcode, err
	}
	if len(asked) == 0 {
		return nil, rcode, nil // some servers leave it out of errors
	}
	if len(asked) != 1 || asked[0].name != q.name || asked[0].qtype != q.qtype {
		return nil, rcode, errors.New("the answer is for another question")
	}
	names := map[string]bool{q.name: true}
	for grown := true; grown; { // aliases may come in any order
		grown = false
		for _, r := range recs {
			if r.cname != "" && names[r.owner] && !names[r.cname] {
				names[r.cname], grown = true, true
			}
		}
	}
	for _, r := range recs {
		if r.addr.IsValid() && names[r.owner] {
			addrs = append(addrs, r.addr)
		}
	}
	return addrs, rcode, nil
}

// parseResponse reads the questions of a response, the A, AAAA and CNAME
// records of its answer section, and its RCODE.
func parseResponse(msg []byte) (recs []record, asked []question, rcode int, err error) {
	if len(msg) < headerLen || msg[2]&0x80 == 0 {
		return nil, nil, 0, errMalformed
	}
	rcode = int(msg[3] & 0x0F)
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := headerLen
	for i := 0; i < qd; i++ {
		name, o, err := readName(msg, off)
		if err != nil || o+4 > len(msg) {
			return nil, nil, rcode, errMalformed
		}
		asked = append(asked, question{name: name, qtype: binary.BigEndian.Uint16(msg[o:])})
		off = o + 4
	}
	for i := 0; i < an; i++ {
		owner, o, err := readName(msg, off)
		if err != nil || o+10 > len(msg) {
			return nil, nil, rcode, errMalformed
		}
		typ := binary.BigEndian.Uint16(msg[o:])
		rdlen := int(binary.BigEndian.Uint16(msg[o+8:]))
		rd := o + 10
		if rd+rdlen > len(msg) {
			return nil, nil, rcode, errMalformed
		}
		switch {
		case typ == typeA && rdlen == 4:
			recs = append(recs, record{owner: owner, addr: netip.AddrFrom4([4]byte(msg[rd : rd+4]))})
		case typ == typeAAAA && rdlen == 16:
			recs = append(recs, record{owner: owner, addr: netip.AddrFrom16([16]byte(msg[rd : rd+16])).Unmap()})
		case typ == typeCNAME:
			target, _, err := readName(msg, rd)
			if err != nil {
				return nil, nil, rcode, errMalformed
			}
			recs = append(recs, record{owner: owner, cname: target})
		}
		off = rd + rdlen
	}
	return recs, asked, rcode, nil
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

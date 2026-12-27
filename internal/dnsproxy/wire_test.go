package dnsproxy

import (
	"net/netip"
	"testing"
)

func TestReadNameCompressionAndLimits(t *testing.T) {
	q := query(1, "www.Example.COM", typeA)
	r := answer(q, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::2"))
	_, asked, err := parseQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	addrs, rc, err := answersTo(r, asked)
	if err != nil || rc != 0 || len(addrs) != 2 || addrs[0].String() != "192.0.2.1" || addrs[1].String() != "2001:db8::2" {
		t.Fatalf("answersTo = %v %d %v", addrs, rc, err)
	}
	_, qq, err := parseQuery(q)
	if err != nil || qq.name != "www.example.com" || qq.qtype != typeA {
		t.Fatalf("parseQuery = %+v %v", qq, err)
	}
	// Truncated answers are rejected, not read past the end.
	if _, _, err := answersTo(r[:len(r)-3], asked); err == nil {
		t.Error("truncated answer accepted")
	}
	// Queries only: a response is not a query.
	if _, _, err := parseQuery(r); err == nil {
		t.Error("response accepted as a query")
	}
	// A name of more than 255 bytes.
	long := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for i := 0; i < 5; i++ {
		long = append(long, 63)
		for j := 0; j < 63; j++ {
			long = append(long, 'a')
		}
	}
	long = append(long, 0, 0, 1, 0, 1)
	if _, _, err := parseQuery(long); err == nil {
		t.Error("over-long name accepted")
	}
}

func TestReplyEchoesQuestion(t *testing.T) {
	q := query(0xBEEF, "a.example.com", typeAAAA)
	_, qq, _ := parseQuery(q)
	r := reply(q, qq, rcodeNXDomain)
	if r[0] != 0xBE || r[1] != 0xEF || r[2]&0x80 == 0 || r[2]&0x01 == 0 || int(r[3]&0x0F) != rcodeNXDomain {
		t.Fatalf("header %x", r[:4])
	}
	if string(r[headerLen:]) != string(q[headerLen:]) {
		t.Fatal("question not echoed")
	}
}

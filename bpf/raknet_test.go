package bpf

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

// TestBedrockValidation runs the loaded program on crafted datagrams to a
// RakNet-validated port. It needs CAP_BPF and skips without it.
func TestBedrockValidation(t *testing.T) {
	_ = rlimit.RemoveMemlock()
	spec, err := LoadEdgeFilter()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range spec.Maps {
		m.Pinning = ebpf.PinNone
	}
	var objs EdgeFilterObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		var ve *ebpf.VerifierError
		if errors.As(err, &ve) {
			t.Fatalf("verifier rejected the program: %+v", ve)
		}
		t.Skipf("cannot load the XDP program here: %v", err)
	}
	defer objs.Close()

	if err := objs.EdgeConfigMap.Put(uint32(0), EdgeFilterEdgeConfig{Mode: 1}); err != nil {
		t.Fatal(err)
	}
	if err := objs.ProtectedPorts.Put(EdgeFilterEdgePortKey{Port: 19132, Proto: 17}, EdgeFilterEdgePortValue{Flags: 1}); err != nil {
		t.Fatal(err)
	}

	magic := []byte{0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78}
	ping := append(append([]byte{0x01}, make([]byte, 8)...), magic...)
	stun := []byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	const pass, drop = 2, 1
	cases := []struct {
		name    string
		payload []byte
		want    uint32
	}{
		{"raknet ping", ping, pass},
		{"raknet connected", []byte{0x84, 0, 0, 0}, pass},
		{"stun binding request", stun, pass},
		{"dtls 1.2 handshake", []byte{0x16, 0xfe, 0xfd, 0, 0}, pass},
		{"dtls 1.3 ciphertext", []byte{0x2c, 0x00, 0x01}, pass},
		{"ping without magic", append([]byte{0x01}, make([]byte, 24)...), drop},
		{"stun without cookie", []byte{0x00, 0x01, 0, 0, 0, 0, 0, 0}, drop},
		{"tls, not dtls", []byte{0x16, 0x03, 0x03, 0, 0}, drop},
		{"random", []byte{0x55, 0x55, 0x55}, drop},
	}
	for _, c := range cases {
		ret, err := objs.EdgeFilter.Run(&ebpf.RunOptions{Data: udp4(19132, c.payload)})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if ret != c.want {
			t.Errorf("%s: verdict %d, want %d", c.name, ret, c.want)
		}
	}
}

// udp4 builds an Ethernet/IPv4/UDP frame from 203.0.113.7 to dport.
func udp4(dport uint16, payload []byte) []byte {
	b := make([]byte, 14+20+8+len(payload))
	binary.BigEndian.PutUint16(b[12:], 0x0800)
	ip := b[14:]
	ip[0], ip[8], ip[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(ip[2:], uint16(20+8+len(payload)))
	copy(ip[12:], []byte{203, 0, 113, 7})
	copy(ip[16:], []byte{198, 51, 100, 1})
	u := ip[20:]
	binary.BigEndian.PutUint16(u[0:], 40000)
	binary.BigEndian.PutUint16(u[2:], dport)
	binary.BigEndian.PutUint16(u[4:], uint16(8+len(payload)))
	copy(u[8:], payload)
	return b
}

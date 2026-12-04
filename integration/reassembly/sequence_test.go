package reassembly_test

import (
	"testing"

	"github.com/kubeshark/gopacket"
	"github.com/kubeshark/gopacket/layers"
	"github.com/kubeshark/gopacket/reassembly"
)

func TestSequenceDifferenceRollover(t *testing.T) {
	for _, tc := range []struct {
		name     string
		from, to reassembly.Sequence
		want     int
	}{
		{"equal_zero", 0, 0, 0},
		{"equal_last", 0xFFFFFFFF, 0xFFFFFFFF, 0},
		{"ordinary", 100, 104, 4},
		{"single_byte", 0xFFFFFFFF, 0, 1},
		{"two_bytes", 0xFFFFFFFE, 0, 2},
		{"spanning_zero", 0xFFFFFFFE, 2, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.from.Difference(tc.to); got != tc.want {
				t.Fatalf("forward difference = %d, want %d", got, tc.want)
			}
			if got := tc.to.Difference(tc.from); got != -tc.want {
				t.Fatalf("reverse difference = %d, want %d", got, -tc.want)
			}
		})
	}
}

func TestTCPOptionCheckRollover(t *testing.T) {
	for _, tc := range []struct {
		name    string
		nextSeq reassembly.Sequence
		seq     uint32
		payload string
		reject  bool
	}{
		{"within_window", 0xFFFFFFFF, 0, "x", false},
		{"past_window_edge", 0xFFFFFFFF, 2, "x", true},
		{"previous_payload", 0, 0xFFFFFFFF, "ab", true},
		{"keepalive_previous_byte", 0, 0xFFFFFFFF, "x", false},
		{"too_old_keepalive", 0, 0xFFFFFFFE, "x", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, direction := range []reassembly.TCPFlowDirection{reassembly.TCPDirClientToServer, reassembly.TCPDirServerToClient} {
				options := reassembly.NewTCPOptionCheck()
				start := false
				if err := options.Accept(&layers.TCP{SYN: true, Window: 2}, gopacket.CaptureInfo{}, direction.Reverse(), -1, &start); err != nil {
					t.Fatal(err)
				}
				packet := layers.TCP{Seq: tc.seq, ACK: true, BaseLayer: layers.BaseLayer{Payload: []byte(tc.payload)}}
				err := options.Accept(&packet, gopacket.CaptureInfo{}, direction, tc.nextSeq, &start)
				if (err != nil) != tc.reject {
					t.Fatalf("direction %v: error = %v, want rejection %v", direction, err, tc.reject)
				}
			}
		})
	}
}

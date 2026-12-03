package reassembly_test

import (
	"testing"
	"time"

	"github.com/kubeshark/gopacket/layers"
	"github.com/kubeshark/gopacket/reassembly"
)

func TestEmptyFINPreservesGapAndReordering(t *testing.T) {
	for _, tc := range []struct {
		name      string
		fill      bool
		duplicate bool
	}{
		{name: "flush_gap"},
		{name: "flush_gap_duplicate", duplicate: true},
		{name: "late_segment", fill: true},
		{name: "late_segment_duplicate", fill: true, duplicate: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			factory := &flushTestFactory{streams: make(map[layers.TCPPort]*flushTestStream)}
			a := reassembly.NewAssembler(reassembly.NewStreamPool(factory))
			a.MaxBufferedPagesPerConnection = 2
			now := time.Unix(1000, 0)
			for _, reverse := range []bool{false, true} {
				assembleFlushTestPacket(t, a, 1234, reverse, 100, true, false, "ab", now)
				factory.streams[1234].keepClosed = true
				assembleFlushTestPacket(t, a, 1234, reverse, 105, false, true, "", now)
				if tc.duplicate {
					assembleFlushTestPacket(t, a, 1234, reverse, 105, false, true, "", now)
				}
				if tc.fill {
					assembleFlushTestPacket(t, a, 1234, reverse, 103, false, false, "cd", now)
				}
			}
			stream := factory.streams[1234]
			want := [2][]flushTestDelivery{
				{{"ab", 0}},
				{{"ab", 0}},
			}
			wantFlushed, wantClosed := 2, 2
			if tc.fill {
				want[0] = append(want[0], flushTestDelivery{"cd", 0})
				want[1] = append(want[1], flushTestDelivery{"cd", 0})
				wantFlushed, wantClosed = 0, 0
				if stream.completed != 1 {
					t.Fatalf("filled stream completion count = %d, want 1", stream.completed)
				}
			} else if stream.completed != 0 {
				t.Fatal("stream closed before its missing suffix was flushed")
			}
			wantFlushTestDeliveries(t, stream, want)
			opt := reassembly.FlushOptions{T: now.Add(time.Second)}
			if flushed, closed := a.FlushWithOptions(opt); flushed != wantFlushed || closed != wantClosed {
				t.Fatalf("flush counts = (%d, %d), want (%d, %d)", flushed, closed, wantFlushed, wantClosed)
			}
			if !tc.fill {
				want[0] = append(want[0], flushTestDelivery{"", 2})
				want[1] = append(want[1], flushTestDelivery{"", 2})
			}
			wantFlushTestDeliveries(t, stream, want)
			if stream.completed != 1 {
				t.Fatalf("completion count = %d, want 1", stream.completed)
			}
			if flushed, closed := a.FlushWithOptions(opt); flushed != 0 || closed != 0 {
				t.Fatalf("repeated flush counts = (%d, %d), want (0, 0)", flushed, closed)
			}
			wantFlushTestDeliveries(t, stream, want)
		})
	}
}

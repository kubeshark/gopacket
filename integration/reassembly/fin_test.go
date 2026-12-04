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
				assembleFlushTestPacket(t, a, 1234, reverse, 100, layers.TCP{SYN: true}, "ab", now)
				factory.streams[1234].keepClosed = true
				assembleFlushTestPacket(t, a, 1234, reverse, 105, layers.TCP{FIN: true}, "", now)
				if tc.duplicate {
					assembleFlushTestPacket(t, a, 1234, reverse, 105, layers.TCP{FIN: true}, "", now)
				}
				if tc.fill {
					assembleFlushTestPacket(t, a, 1234, reverse, 103, layers.TCP{}, "cd", now)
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

func TestCoveredTerminalPreservesQueuedPayloadAndPageBudget(t *testing.T) {
	for _, terminal := range []struct {
		name  string
		flags layers.TCP
	}{
		{"fin", layers.TCP{FIN: true}},
		{"rst", layers.TCP{RST: true}},
	} {
		for _, layout := range []struct {
			name          string
			before, after bool
		}{
			{"only_page", false, false},
			{"first_page", false, true},
			{"middle_page", true, true},
			{"last_page", true, false},
		} {
			for _, overlap := range []struct {
				name    string
				seq     uint32
				payload string
				want    string
			}{
				{"empty_start", 105, "", "efghijklmn"},
				{"empty_middle", 109, "", "efghijklmn"},
				{"empty_last", 114, "", "efghijklmn"},
				{"contained_payload", 109, "IJK", "efghIJKlmn"},
			} {
				t.Run(terminal.name+"/"+layout.name+"/"+overlap.name, func(t *testing.T) {
					factory := &flushTestFactory{streams: make(map[layers.TCPPort]*flushTestStream)}
					a := reassembly.NewAssembler(reassembly.NewStreamPool(factory))
					defer a.FlushAll()
					a.MaxBufferedPagesPerConnection = 4
					now := time.Unix(1000, 0)
					var want [2][]flushTestDelivery
					for direction, reverse := range []bool{false, true} {
						assembleFlushTestPacket(t, a, 1234, reverse, 100, layers.TCP{SYN: true}, "ab", now)
						want[direction] = append(want[direction], flushTestDelivery{"ab", 0})
						missing := "cd"
						if layout.before {
							assembleFlushTestPacket(t, a, 1234, reverse, 104, layers.TCP{}, "d", now)
							missing = "c"
						}
						assembleFlushTestPacket(t, a, 1234, reverse, 105, layers.TCP{}, "efghijklmn", now)
						tail := overlap.want
						if layout.after {
							assembleFlushTestPacket(t, a, 1234, reverse, 115, layers.TCP{}, "op", now)
							tail += "op"
						}
						for duplicate := 0; duplicate < 3; duplicate++ {
							assembleFlushTestPacket(t, a, 1234, reverse, overlap.seq, terminal.flags, overlap.payload, now)
						}
						stream := factory.streams[1234]
						wantFlushTestDeliveries(t, stream, want)
						assembleFlushTestPacket(t, a, 1234, reverse, 103, layers.TCP{}, missing, now)
						want[direction] = append(want[direction], flushTestDelivery{"cd" + tail, 0})
						wantFlushTestDeliveries(t, stream, want)
						assembleFlushTestPacket(t, a, 1234, reverse, 105+uint32(len(tail)), layers.TCP{FIN: true}, "", now)
						want[direction] = append(want[direction], flushTestDelivery{"", 0})
						wantFlushTestDeliveries(t, stream, want)
					}
					if got := factory.streams[1234].completed; got != 1 {
						t.Fatalf("completion count = %d, want 1", got)
					}

					a.MaxBufferedPagesTotal = 2
					assembleFlushTestPacket(t, a, 1235, false, 100, layers.TCP{SYN: true}, "ab", now)
					assembleFlushTestPacket(t, a, 1235, false, 105, layers.TCP{}, "ef", now)
					probe := factory.streams[1235]
					wantFlushTestDeliveries(t, probe, [2][]flushTestDelivery{{{"ab", 0}}, nil})
					assembleFlushTestPacket(t, a, 1235, false, 103, layers.TCP{}, "cd", now)
					wantFlushTestDeliveries(t, probe, [2][]flushTestDelivery{{{"ab", 0}, {"cdef", 0}}, nil})
				})
			}
		}
	}
}

func TestContainedTerminalPayloadPreservesBoundary(t *testing.T) {
	for _, terminal := range []struct {
		name           string
		flags          layers.TCP
		queuedTerminal bool
	}{
		{"fin_payload", layers.TCP{FIN: true}, false},
		{"rst_payload", layers.TCP{RST: true}, false},
		{"fin_queued", layers.TCP{FIN: true}, true},
		{"rst_queued", layers.TCP{RST: true}, true},
	} {
		t.Run(terminal.name, func(t *testing.T) {
			factory := &flushTestFactory{streams: make(map[layers.TCPPort]*flushTestStream)}
			a := reassembly.NewAssembler(reassembly.NewStreamPool(factory))
			defer a.FlushAll()
			a.MaxBufferedPagesPerConnection = 2
			if terminal.queuedTerminal {
				a.MaxBufferedPagesPerConnection++
			}
			now := time.Unix(1000, 0)
			for _, reverse := range []bool{false, true} {
				assembleFlushTestPacket(t, a, 1234, reverse, 100, layers.TCP{SYN: true}, "ab", now)
				assembleFlushTestPacket(t, a, 1234, reverse, 105, layers.TCP{}, "efghijklmn", now)
				flags := terminal.flags
				if terminal.queuedTerminal {
					assembleFlushTestPacket(t, a, 1234, reverse, 115, flags, "", now)
					flags = layers.TCP{}
				}
				assembleFlushTestPacket(t, a, 1234, reverse, 112, flags, "LMN", now)
				assembleFlushTestPacket(t, a, 1234, reverse, 103, layers.TCP{}, "cd", now)
			}
			stream := factory.streams[1234]
			wantFlushTestDeliveries(t, stream, [2][]flushTestDelivery{
				{{"ab", 0}, {"cdefghijkLMN", 0}},
				{{"ab", 0}, {"cdefghijkLMN", 0}},
			})
			if stream.completed != 1 {
				t.Fatalf("completion count = %d, want 1", stream.completed)
			}
		})
	}
}

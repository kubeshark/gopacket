package reassembly

import (
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubeshark/gopacket"
	"github.com/kubeshark/gopacket/layers"
	"github.com/kubeshark/tracerproto/pkg/unixpacket"
)

func TestReusedTerminalPagesPreserveMultiPagePayload(t *testing.T) {
	for _, terminalPage := range []struct {
		name  string
		index int
	}{
		{"first_page", 0},
		{"middle_page", 1},
	} {
		for _, delivery := range []string{"gap_fill", "overlap"} {
			for _, direction := range []struct {
				name    string
				reverse bool
				index   int
			}{
				{"client", false, 0},
				{"server", true, 1},
			} {
				t.Run(terminalPage.name+"/"+delivery+"/"+direction.name, func(t *testing.T) {
					stream := &pageReuseStream{}
					a := NewAssembler(NewStreamPool(stream))
					defer a.FlushAll()
					a.MaxBufferedPagesPerConnection = 8
					retired := &page{start: true, end: true}
					allocated := 0
					a.pc.pagePool = &sync.Pool{New: func() interface{} {
						index := allocated
						allocated++
						if index == terminalPage.index {
							return retired
						}
						return new(page)
					}}

					assemblePageReusePacket(t, a, false, 100, layers.TCP{SYN: true}, "ab")
					assemblePageReusePacket(t, a, true, 100, layers.TCP{SYN: true}, "ab")
					payload := strings.Repeat("x", 2*pageBytes+17)
					assemblePageReusePacket(t, a, direction.reverse, 105, layers.TCP{}, payload)
					if got := string(stream.data[direction.index]); got != "ab" {
						t.Fatalf("queued delivery = %q, want ab", got)
					}
					fill := "cd"
					if delivery == "overlap" {
						payload = strings.ToUpper(payload)
						fill += payload
					}
					assemblePageReusePacket(t, a, direction.reverse, 103, layers.TCP{}, fill)
					want := "abcd" + payload
					if got := string(stream.data[direction.index]); got != want {
						t.Fatalf("reassembled payload = %q, want %q", got, want)
					}
					if stream.ended != [2]int{} || stream.completed != 0 {
						t.Fatalf("premature closure: ended=%v completed=%d", stream.ended, stream.completed)
					}

					next := uint32(105 + len(payload))
					assemblePageReusePacket(t, a, direction.reverse, next, layers.TCP{}, "more")
					if got := string(stream.data[direction.index]); got != want+"more" {
						t.Fatalf("continued payload = %q, want %q", got, want+"more")
					}
					assemblePageReusePacket(t, a, direction.reverse, next+4, layers.TCP{FIN: true}, "")
					assemblePageReusePacket(t, a, !direction.reverse, 103, layers.TCP{FIN: true}, "")
					if stream.ended != [2]int{1, 1} || stream.completed != 1 {
						t.Fatalf("terminal closure: ended=%v completed=%d", stream.ended, stream.completed)
					}
				})
			}
		}
	}
}

type pageReuseStream struct {
	data      [2][]byte
	ended     [2]int
	completed int
}

func (s *pageReuseStream) New(_, _ gopacket.Flow, _ *layers.TCP, _ AssemblerContext) Stream {
	return s
}

func (s *pageReuseStream) Accept(_ *layers.TCP, _ gopacket.CaptureInfo, _ TCPFlowDirection, _ Sequence, _ *bool, _ AssemblerContext) bool {
	return true
}

func (s *pageReuseStream) ReceivePacket(gopacket.Packet, *layers.TCP, TCPFlowDirection) {}

func (s *pageReuseStream) ReassembledSG(sg ScatterGather, _ AssemblerContext) {
	direction, _, end, _ := sg.Info()
	index := 0
	if direction == TCPDirServerToClient {
		index = 1
	}
	length, _ := sg.Lengths()
	s.data[index] = append(s.data[index], sg.Fetch(length)...)
	if end {
		s.ended[index]++
	}
}

func (s *pageReuseStream) ReassemblyComplete(AssemblerContext) bool {
	s.completed++
	return true
}

type pageReuseContext struct {
	gopacket.CaptureInfo
}

func (c pageReuseContext) GetCaptureInfo() gopacket.CaptureInfo {
	return c.CaptureInfo
}

func assemblePageReusePacket(t *testing.T, a *Assembler, reverse bool, seq uint32, flags layers.TCP, payload string) {
	t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: net.IP{1, 2, 3, 4}, DstIP: net.IP{5, 6, 7, 8}}
	tcp := &flags
	tcp.SrcPort, tcp.DstPort, tcp.Seq = 1234, 80, seq
	if reverse {
		ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
		tcp.SrcPort, tcp.DstPort = tcp.DstPort, tcp.SrcPort
	}
	buffer := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{FixLengths: true}, ip, tcp, gopacket.Payload(payload)); err != nil {
		t.Fatal(err)
	}
	packet := gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeIPv4, gopacket.Default, 0, unixpacket.PacketSent)
	if err := packet.ErrorLayer(); err != nil {
		t.Fatal(err.Error())
	}
	a.AssembleWithContext(packet, packet.TransportLayer().(*layers.TCP), pageReuseContext{gopacket.CaptureInfo{Timestamp: time.Unix(1000, 0)}})
}

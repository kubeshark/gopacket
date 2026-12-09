// Copyright 2026 Kubeshark. All rights reserved.
//
// Use of this source code is governed by a BSD-style license
// that can be found in the LICENSE file in the root of the source
// tree.

package pcapgo

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/kubeshark/gopacket"
	"github.com/kubeshark/gopacket/layers"
)

func TestSigfigsRoundTrip(t *testing.T) {
	for name, newWriter := range map[string]func(*bytes.Buffer) *Writer{
		"micro": func(b *bytes.Buffer) *Writer { return NewWriter(b) },
		"nano":  func(b *bytes.Buffer) *Writer { return NewWriterNanos(b) },
	} {
		for _, sigfigs := range []uint32{0, SigfigsCaptureClock} {
			var buf bytes.Buffer
			if err := newWriter(&buf).WriteFileHeaderSigfigs(65536, layers.LinkTypeEthernet, sigfigs); err != nil {
				t.Fatal(err)
			}
			r, err := NewReader(&buf)
			if err != nil {
				t.Fatal(err)
			}
			if r.Sigfigs() != sigfigs || r.Snaplen() != 65536 || r.LinkType() != layers.LinkTypeEthernet {
				t.Fatalf("%s: got sigfigs %x snaplen %d linktype %v", name, r.Sigfigs(), r.Snaplen(), r.LinkType())
			}
		}
	}
}

func TestWriteFileHeaderLeavesSigfigsZero(t *testing.T) {
	var buf bytes.Buffer
	if err := NewWriter(&buf).WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(buf.Bytes()[12:16]); got != 0 {
		t.Fatalf("sigfigs = %x", got)
	}
}

func TestSigfigsBigEndian(t *testing.T) {
	for _, magic := range []uint32{magicMicrosecondsBigendian, magicNanosecondsBigendian} {
		hdr := make([]byte, 24)
		binary.LittleEndian.PutUint32(hdr[0:4], magic)
		binary.BigEndian.PutUint16(hdr[4:6], versionMajor)
		binary.BigEndian.PutUint16(hdr[6:8], versionMinor)
		binary.BigEndian.PutUint32(hdr[12:16], SigfigsCaptureClock)
		binary.BigEndian.PutUint32(hdr[16:20], 65536)
		binary.BigEndian.PutUint32(hdr[20:24], uint32(layers.LinkTypeEthernet))
		r, err := NewReader(bytes.NewReader(hdr))
		if err != nil {
			t.Fatal(err)
		}
		if r.Sigfigs() != SigfigsCaptureClock {
			t.Fatalf("magic %x: sigfigs = %x", magic, r.Sigfigs())
		}
	}
}

func TestCaptureClockRejectsZeroOrEstimatedTimestamp(t *testing.T) {
	payload := []byte{1, 2, 3, 4}

	var buf bytes.Buffer
	w := NewWriterNanos(&buf)
	if err := w.WriteFileHeaderSigfigs(65536, layers.LinkTypeEthernet, SigfigsCaptureClock); err != nil {
		t.Fatal(err)
	}
	headerLen := buf.Len()

	for name, ci := range map[string]gopacket.CaptureInfo{
		"zero":      {CaptureLength: len(payload), Length: len(payload)},
		"estimated": {Timestamp: time.Unix(1700000000, 0), TimestampEstimated: true, CaptureLength: len(payload), Length: len(payload)},
	} {
		if err := w.WritePacket(ci, payload); err == nil {
			t.Fatalf("%s: expected error on capture-clock writer", name)
		}
		if buf.Len() != headerLen {
			t.Fatalf("%s: rejected packet wrote %d bytes", name, buf.Len()-headerLen)
		}
	}

	okCI := gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(payload), Length: len(payload)}
	if err := w.WritePacket(okCI, payload); err != nil {
		t.Fatalf("capture timestamp rejected: %v", err)
	}

	var plain bytes.Buffer
	pw := NewWriter(&plain)
	if err := pw.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	for name, ci := range map[string]gopacket.CaptureInfo{
		"zero":      {CaptureLength: len(payload), Length: len(payload)},
		"estimated": {Timestamp: time.Unix(1700000000, 0), TimestampEstimated: true, CaptureLength: len(payload), Length: len(payload)},
	} {
		if err := pw.WritePacket(ci, payload); err != nil {
			t.Fatalf("plain writer rejected %s timestamp: %v", name, err)
		}
	}
}

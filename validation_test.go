package apkparser

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeChunkHeader appends a ResChunk_header to buf.
func writeChunkHeader(buf *bytes.Buffer, id uint16, headerLen uint16, totalLen uint32) {
	binary.Write(buf, binary.LittleEndian, id)
	binary.Write(buf, binary.LittleEndian, headerLen)
	binary.Write(buf, binary.LittleEndian, totalLen)
}

func TestParseChunkHeader(t *testing.T) {
	tests := []struct {
		name      string
		id        uint16
		headerLen uint16
		totalLen  uint32
		wantErr   string // substring; empty means expect success
	}{
		{
			name:      "valid",
			id:        chunkAxmlFile,
			headerLen: 8,
			totalLen:  100,
		},
		{
			name:      "valid/large header",
			id:        chunkStringTable,
			headerLen: 28,
			totalLen:  1024,
		},
		{
			name:      "header too small",
			id:        chunkAxmlFile,
			headerLen: 4,
			totalLen:  100,
			wantErr:   "chunk header size 4 is smaller than minimum",
		},
		{
			name:      "header zero",
			id:        chunkAxmlFile,
			headerLen: 0,
			totalLen:  100,
			wantErr:   "chunk header size 0 is smaller than minimum",
		},
		{
			name:      "total smaller than header",
			id:        chunkAxmlFile,
			headerLen: 8,
			totalLen:  4,
			wantErr:   "chunk total size 4 is smaller than header size 8",
		},
		{
			name:      "total equals header",
			id:        chunkAxmlFile,
			headerLen: 8,
			totalLen:  8,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			writeChunkHeader(&buf, tt.id, tt.headerLen, tt.totalLen)

			id, hdrLen, totalLen, err := parseChunkHeader(&buf)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error %q does not contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if id != tt.id || hdrLen != tt.headerLen || totalLen != tt.totalLen {
				t.Fatalf("got id=%d hdrLen=%d totalLen=%d, want %d/%d/%d",
					id, hdrLen, totalLen, tt.id, tt.headerLen, tt.totalLen)
			}
		})
	}
}

func TestParseXml_InnerChunkOverflowsParent(t *testing.T) {
	var buf bytes.Buffer

	// Outer AXML chunk: 8-byte header + 16 bytes of data = 24 total.
	writeChunkHeader(&buf, chunkAxmlFile, 8, 24)

	// Inner chunk claiming 1000 bytes, but only 16 bytes remain in parent.
	writeChunkHeader(&buf, chunkStringTable, 8, 1000)
	buf.Write(make([]byte, 8)) // fill the remaining 8 bytes of parent data

	enc := xml.NewEncoder(io.Discard)
	err := ParseXml(&buf, enc, nil)
	if err == nil {
		t.Fatal("expected error for inner chunk overflowing parent")
	}
	if !strings.Contains(err.Error(), "claims") || !strings.Contains(err.Error(), "remain") {
		t.Fatalf("unexpected error: %s", err)
	}
}

// stringPoolChunk builds a UTF-8 string pool chunk holding strs.
func stringPoolChunk(strs ...string) []byte {
	var data bytes.Buffer
	offsets := make([]uint32, 0, len(strs))
	for _, s := range strs {
		offsets = append(offsets, uint32(data.Len()))
		data.Write([]byte{byte(len(s)), byte(len(s))})
		data.WriteString(s)
		data.WriteByte(0)
	}
	for data.Len()%4 != 0 {
		data.WriteByte(0)
	}
	stringsStart := 28 + 4*len(strs)
	var b bytes.Buffer
	writeChunkHeader(&b, chunkStringTable, 28, uint32(stringsStart+data.Len()))
	binary.Write(&b, binary.LittleEndian, []uint32{uint32(len(strs)), 0, stringFlagUtf8, uint32(stringsStart), 0})
	binary.Write(&b, binary.LittleEndian, offsets)
	b.Write(data.Bytes())
	return b.Bytes()
}

// Obfuscated manifests pad the document with chunks Android skips: types
// outside the XML node range (0x7fbc, 0x9999) anywhere, and unknown types
// inside the range (0x0105, 0x017e) once the document body has started.
func TestParseXml_SkipsUnknownChunks(t *testing.T) {
	orig, err := os.ReadFile(filepath.Join("testdata", "a3ee88cf1492237a1be846df824f9de30a6f779973fe3c41c7d7ed0be644ba37.bin"))
	if err != nil {
		t.Fatal(err)
	}
	headerLen := int(binary.LittleEndian.Uint16(orig[2:]))
	// The first node follows the string pool and the resource map.
	body := headerLen
	for id := binary.LittleEndian.Uint16(orig[body:]); id == chunkStringTable || id == chunkResourceIds; id = binary.LittleEndian.Uint16(orig[body:]) {
		body += int(binary.LittleEndian.Uint32(orig[body+4:]))
	}

	parse := func(data []byte) string {
		var out bytes.Buffer
		if err := ParseXml(bytes.NewReader(data), xml.NewEncoder(&out), nil); err != nil {
			t.Fatalf("parse failed: %s", err)
		}
		return out.String()
	}
	want := parse(orig)
	if !strings.Contains(want, "com.zgeGdx510.sucrurg") {
		t.Fatalf("package name missing from output:\n%s", want)
	}

	for _, c := range []struct {
		id, headerLen uint16
		at            int
	}{
		{0x7fbc, 8, headerLen},
		{0x9999, 8, headerLen},
		{0x0105, 16, body},
		{0x017e, 16, body},
	} {
		var junk bytes.Buffer
		writeChunkHeader(&junk, c.id, c.headerLen, 8+64)
		junk.Write(bytes.Repeat([]byte{0x56}, 64))

		padded := append([]byte{}, orig[:c.at]...)
		padded = append(padded, junk.Bytes()...)
		padded = append(padded, orig[c.at:]...)
		binary.LittleEndian.PutUint32(padded[4:], uint32(len(padded)))

		if got := parse(padded); got != want {
			t.Fatalf("chunk 0x%04x changed output:\n%s\nwant:\n%s", c.id, got, want)
		}
	}
}

// Android reads the string pool and resource map only before the first chunk
// in the XML node range (a later one replaces an earlier one) and skips them
// in the document body.
func TestParseXml_PoolAndResourceMapPosition(t *testing.T) {
	// <application x="true">: tag name is string 1, attribute name string 0.
	var tag bytes.Buffer
	writeChunkHeader(&tag, chunkXmlTagStart, 16, 56)
	binary.Write(&tag, binary.LittleEndian, []uint32{1, 0xffffffff, 0xffffffff, 1})
	binary.Write(&tag, binary.LittleEndian, []uint16{20, 20, 1, 0, 0, 0})
	binary.Write(&tag, binary.LittleEndian, []uint32{0xffffffff, 0, 0xffffffff})
	binary.Write(&tag, binary.LittleEndian, []uint16{8, AttrTypeIntBool << 8})
	binary.Write(&tag, binary.LittleEndian, uint32(1))
	var end bytes.Buffer
	writeChunkHeader(&end, chunkXmlTagEnd, 16, 24)
	binary.Write(&end, binary.LittleEndian, []uint32{1, 0xffffffff, 0xffffffff, 1})
	resMap := func(id uint32) []byte {
		var b bytes.Buffer
		writeChunkHeader(&b, chunkResourceIds, 8, 12)
		binary.Write(&b, binary.LittleEndian, id)
		return b.Bytes()
	}
	var unknown bytes.Buffer
	writeChunkHeader(&unknown, 0x0105, 16, 16)
	unknown.Write(make([]byte, 8))

	pool := stringPoolChunk("x", "application")
	evilPool := stringPoolChunk("x", "evil")
	const label, name = 0x01010001, 0x01010003

	tests := []struct {
		name   string
		chunks [][]byte
		want   string
	}{
		{"pool after first node", [][]byte{pool, tag.Bytes(), evilPool, tag.Bytes(), end.Bytes(), end.Bytes()},
			`<application x="true"><application x="true"></application></application>`},
		{"pool after unknown in-range chunk", [][]byte{pool, unknown.Bytes(), evilPool, tag.Bytes(), end.Bytes()},
			`<application x="true"></application>`},
		{"resource map after first node", [][]byte{pool, tag.Bytes(), resMap(label), tag.Bytes(), end.Bytes(), end.Bytes()},
			`<application x="true"><application x="true"></application></application>`},
		{"second resource map replaces first", [][]byte{pool, resMap(name), resMap(label), tag.Bytes(), end.Bytes()},
			`<application xmlns:android="http://schemas.android.com/apk/res/android" android:label="true"></application>`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := bytes.Join(tt.chunks, nil)
			var doc bytes.Buffer
			writeChunkHeader(&doc, chunkAxmlFile, 8, uint32(8+len(body)))
			doc.Write(body)

			var out bytes.Buffer
			if err := ParseXml(&doc, xml.NewEncoder(&out), nil); err != nil {
				t.Fatalf("parse failed: %s", err)
			}
			if got := out.String(); got != tt.want {
				t.Fatalf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

// Android keeps the first string pool of a resource table.
func TestParseResourceTable_IgnoresSecondStringPool(t *testing.T) {
	body := append(stringPoolChunk("first"), stringPoolChunk("second")...)
	var tbl bytes.Buffer
	writeChunkHeader(&tbl, chunkTable, 12, uint32(12+len(body)))
	binary.Write(&tbl, binary.LittleEndian, uint32(0)) // packageCount
	tbl.Write(body)

	res, err := ParseResourceTable(&tbl)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := res.mainStrings.get(0); s != "first" {
		t.Fatalf("got %q, want %q", s, "first")
	}
}

func TestParseTypeSpec_EntryCountExceedsData(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteByte(1)                                               // id = 1
	buf.WriteByte(0)                                               // padding res0
	binary.Write(&buf, binary.LittleEndian, uint16(0))             // padding res1
	binary.Write(&buf, binary.LittleEndian, uint32(1_000_000))     // entryCount = 1M

	r := &io.LimitedReader{
		R: &buf,
		N: int64(buf.Len()),
	}

	x := &ResourceTable{packages: make(map[uint32]*packageGroup)}
	pkg := &resourcePackage{}
	group := &packageGroup{types: make(map[uint8][]resourceTypeSpec)}

	err := x.parseTypeSpec(r, pkg, group)
	if err == nil {
		t.Fatal("expected error for entry count exceeding available data")
	}
	if !strings.Contains(err.Error(), "exceeds available data") {
		t.Fatalf("unexpected error: %s", err)
	}
}

func TestParseStringTable_StringCountExceedsData(t *testing.T) {
	var buf bytes.Buffer
	stringCnt := uint32(100_000)
	stringOffset := 7*4 + 4*stringCnt // offset that makes remainder = 0

	binary.Write(&buf, binary.LittleEndian, stringCnt)      // stringCnt
	binary.Write(&buf, binary.LittleEndian, uint32(0))       // styleCnt
	binary.Write(&buf, binary.LittleEndian, uint32(0))       // flags (UTF-16)
	binary.Write(&buf, binary.LittleEndian, stringOffset)    // stringsStart
	binary.Write(&buf, binary.LittleEndian, uint32(0))       // stylesStart

	r := &io.LimitedReader{
		R: &buf,
		N: int64(buf.Len()), // only 20 bytes — can't hold 400K offset bytes
	}

	_, err := parseStringTable(r, DefaultMaxStringTableBytes)
	if err == nil {
		t.Fatal("expected error for string count exceeding available data")
	}
	if !strings.Contains(err.Error(), "offset bytes") {
		t.Fatalf("unexpected error: %s", err)
	}
}

func TestParseStringTableWithChunk_TotalLenTooSmall(t *testing.T) {
	var buf bytes.Buffer
	// Chunk with totalLen (4) smaller than headerLen (8).
	// parseChunkHeader rejects this before the uint32 underflow can occur.
	writeChunkHeader(&buf, chunkStringTable, 8, 4)

	_, err := parseStringTableWithChunk(&buf, DefaultMaxStringTableBytes)
	if err == nil {
		t.Fatal("expected error for totalLen < headerLen")
	}
	if !strings.Contains(err.Error(), "chunk total size") {
		t.Fatalf("unexpected error: %s", err)
	}
}

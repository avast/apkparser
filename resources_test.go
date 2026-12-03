package apkparser

import (
	"bytes"
	"encoding/binary"
	"math"
	"strings"
	"testing"
)

const (
	testTypeConfigLen = 32
	testTypeHeaderLen = 8 + 12 + testTypeConfigLen // chunk header + fixed fields + ResTable_config
	testEntryLen      = 16
)

func TestGetEntryConfigsSparseType(t *testing.T) {
	tests := []struct {
		name       string
		flags      uint8
		entryCount uint32 // as declared in the type header
		indexes    []byte
		noEntries  bool // cut the chunk right behind the index table
		want       map[uint32]string
		missing    []uint32
		wantErr    string // expected for every missing entry; default "No entry found."
	}{
		{
			name:       "sparse",
			flags:      tableTypeFlagSparse,
			entryCount: 2,
			indexes:    leBytes(t, []uint16{1, 0, 3, 4}),
			want:       map[uint32]string{1: "first.xml", 3: "second.xml"},
			missing:    []uint32{0, 2, 4, 8}, // 8: the size field of the entry stored right behind the index table
		},
		{
			name:       "dense",
			entryCount: 3,
			indexes:    leBytes(t, []uint32{0, math.MaxUint32, testEntryLen}),
			want:       map[uint32]string{0: "first.xml", 2: "second.xml"},
			missing:    []uint32{1, 3},
		},
		{
			name:       "sparse index table ends exactly at the end of the chunk",
			flags:      tableTypeFlagSparse,
			entryCount: 2,
			indexes:    leBytes(t, []uint16{1, 0, 3, 4}),
			noEntries:  true,
			missing:    []uint32{0, 2, 4},
		},
		{
			name:       "dense last slot ends exactly at the end of the chunk",
			entryCount: 2,
			indexes:    leBytes(t, []uint32{math.MaxUint32, math.MaxUint32}),
			noEntries:  true,
			missing:    []uint32{0, 1, 2},
		},
		{
			name:       "sparse entry count one slot past the chunk",
			flags:      tableTypeFlagSparse,
			entryCount: 3,
			indexes:    leBytes(t, []uint16{1, 0, 3, 4}),
			noEntries:  true,
			missing:    []uint32{5},
			wantErr:    "Failed to read sparse type index",
		},
		{
			name:       "dense entry slot one slot past the chunk",
			entryCount: 4,
			indexes:    leBytes(t, []uint32{0, math.MaxUint32, testEntryLen}),
			noEntries:  true,
			missing:    []uint32{3},
			wantErr:    "Failed to read this type offset",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			table := &ResourceTable{
				mainStrings: stringTable{strings: []string{"first.xml", "second.xml"}},
			}
			pkg := &resourcePackage{
				Name:        "com.example",
				typeStrings: stringTable{strings: []string{"mipmap"}},
				keyStrings:  stringTable{strings: []string{"ic_launcher", "ic_launcher_round"}},
			}
			group := &packageGroup{
				types: map[uint8][]resourceTypeSpec{1: {{Id: 1, Package: pkg}}},
			}

			chunk := typeChunk(t, tc.flags, tc.entryCount, tc.indexes)
			if tc.noEntries {
				chunk = chunk[:testTypeHeaderLen+len(tc.indexes)]
			}
			if err := table.parseType(bytes.NewReader(chunk[8:]), pkg, group, chunk, testTypeHeaderLen); err != nil {
				t.Fatalf("parseType: %v", err)
			}

			for entry, want := range tc.want {
				entries, err := table.getEntryConfigs(group, 0, entry, 1)
				if err != nil {
					t.Fatalf("get entry %d: %v", entry, err)
				}
				if len(entries) != 1 {
					t.Fatalf("entry %d: got %d entries, want 1", entry, len(entries))
				}
				got, err := entries[0].GetValue().String()
				if err != nil {
					t.Fatalf("entry %d string value: %v", entry, err)
				}
				if got != want {
					t.Fatalf("entry %d: got %q, want %q", entry, got, want)
				}
			}

			wantErr := tc.wantErr
			if wantErr == "" {
				wantErr = "No entry found."
			}
			for _, entry := range tc.missing {
				entries, err := table.getEntryConfigs(group, 0, entry, 1)
				if err == nil || !strings.Contains(err.Error(), wantErr) || len(entries) != 0 {
					t.Fatalf("missing entry %d: got %d entries, err %v; want no entries, error containing %q", entry, len(entries), err, wantErr)
				}
			}
		})
	}
}

// typeChunk builds a whole ResTable_type chunk followed by two resource entries
// (key/string index 0 and 1). The index table starts right after the header and
// entriesStart points just behind it.
func typeChunk(t *testing.T, flags uint8, entryCount uint32, indexes []byte) []byte {
	t.Helper()

	var b bytes.Buffer
	writeChunkHeader(&b, chunkTableType, testTypeHeaderLen, uint32(testTypeHeaderLen+len(indexes)+2*testEntryLen))
	writeValue(t, &b, uint8(1)) // id
	writeValue(t, &b, flags)
	writeValue(t, &b, uint16(0)) // res1
	writeValue(t, &b, entryCount)
	writeValue(t, &b, uint32(testTypeHeaderLen+len(indexes)))
	writeValue(t, &b, uint32(testTypeConfigLen))
	b.Write(make([]byte, testTypeConfigLen-4))
	b.Write(indexes)
	writeTestResourceEntry(t, &b, 0, 0)
	writeTestResourceEntry(t, &b, 1, 1)
	return b.Bytes()
}

// leBytes encodes a slice of fixed-size integers little endian.
func leBytes(t *testing.T, v interface{}) []byte {
	t.Helper()
	var b bytes.Buffer
	writeValue(t, &b, v)
	return b.Bytes()
}

func writeTestResourceEntry(t *testing.T, b *bytes.Buffer, keyIndex, stringIndex uint32) {
	t.Helper()
	writeValue(t, b, uint16(8))
	writeValue(t, b, uint16(0))
	writeValue(t, b, keyIndex)
	writeValue(t, b, uint16(8))
	writeValue(t, b, uint8(0))
	writeValue(t, b, uint8(AttrTypeString))
	writeValue(t, b, stringIndex)
}

func writeValue(t *testing.T, b *bytes.Buffer, v interface{}) {
	t.Helper()
	if err := binary.Write(b, binary.LittleEndian, v); err != nil {
		t.Fatal(err)
	}
}

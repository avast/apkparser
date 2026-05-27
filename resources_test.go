package apkparser

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestGetEntryConfigsSparseType(t *testing.T) {
	table := &ResourceTable{
		mainStrings: stringTable{strings: []string{
			"res/mipmap-anydpi-v26/ic_launcher.xml",
			"res/mipmap-anydpi-v26/ic_launcher_round.xml",
		}},
	}
	pkg := &resourcePackage{
		Name:        "com.example",
		typeStrings: stringTable{strings: []string{"mipmap"}},
		keyStrings:  stringTable{strings: []string{"ic_launcher", "ic_launcher_round"}},
	}
	group := &packageGroup{
		types: map[uint8][]resourceTypeSpec{
			1: {{
				Id:      1,
				Package: pkg,
				Configs: []*resourceType{{
					chunkData:    sparseTypeChunk(t),
					entryCount:   2,
					entriesStart: 92,
					indexesStart: 84,
					flags:        tableTypeFlagSparse,
				}},
			}},
		},
	}

	entries, err := table.getEntryConfigs(group, 0, 1, 1)
	if err != nil {
		t.Fatalf("get sparse entry 1: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
	got, err := entries[0].GetValue().String()
	if err != nil {
		t.Fatalf("string value: %v", err)
	}
	if want := "res/mipmap-anydpi-v26/ic_launcher.xml"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	entries, err = table.getEntryConfigs(group, 0, 2, 1)
	if err != nil {
		t.Fatalf("get sparse entry 2: %v", err)
	}
	got, err = entries[0].GetValue().String()
	if err != nil {
		t.Fatalf("string value: %v", err)
	}
	if want := "res/mipmap-anydpi-v26/ic_launcher_round.xml"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func sparseTypeChunk(t *testing.T) []byte {
	t.Helper()

	var b bytes.Buffer
	b.Write(make([]byte, 84))
	writeSparseTypeEntry(t, &b, 1, 0)
	writeSparseTypeEntry(t, &b, 2, 4)
	writeTestResourceEntry(t, &b, 0, 0)
	writeTestResourceEntry(t, &b, 1, 1)
	return b.Bytes()
}

func writeSparseTypeEntry(t *testing.T, b *bytes.Buffer, index, offset uint16) {
	t.Helper()
	writeValue(t, b, index)
	writeValue(t, b, offset)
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

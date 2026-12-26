package apkparser

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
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
		{
			name:       "sparse takes precedence over offset16",
			flags:      tableTypeFlagSparse | tableTypeFlagOffset16,
			entryCount: 2,
			indexes:    leBytes(t, []uint16{1, 0, 3, 4}),
			want:       map[uint32]string{1: "first.xml", 3: "second.xml"},
			missing:    []uint32{0, 2, 4},
		},
		{
			name:       "offset16",
			flags:      tableTypeFlagOffset16,
			entryCount: 4,
			indexes:    leBytes(t, []uint16{0, math.MaxUint16, testEntryLen / 4, math.MaxUint16}),
			want:       map[uint32]string{0: "first.xml", 2: "second.xml"},
			missing:    []uint32{1, 3, 4},
		},
		{
			name:       "offset16 last slot ends exactly at the end of the chunk",
			flags:      tableTypeFlagOffset16,
			entryCount: 2,
			indexes:    leBytes(t, []uint16{math.MaxUint16, math.MaxUint16}),
			noEntries:  true,
			missing:    []uint32{0, 1, 2},
		},
		{
			name:       "offset16 entry slot only partly inside the chunk",
			flags:      tableTypeFlagOffset16,
			entryCount: 5,
			indexes:    append(leBytes(t, []uint16{0, math.MaxUint16, testEntryLen / 4, math.MaxUint16}), 0),
			noEntries:  true,
			missing:    []uint32{4},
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

func TestGetEntryConfigsCompactEntries(t *testing.T) {
	table := &ResourceTable{
		mainStrings: stringTable{strings: []string{"zero", "one"}},
	}
	pkg := &resourcePackage{
		Name:        "com.example",
		typeStrings: stringTable{strings: []string{"string"}},
		keyStrings:  stringTable{strings: []string{"first", "second", "third"}},
	}
	group := &packageGroup{
		types: map[uint8][]resourceTypeSpec{1: {{Id: 1, Package: pkg}}},
	}

	var entries bytes.Buffer
	writeCompactTestEntry(t, &entries, 0, tableEntryCompact|uint16(AttrTypeString)<<8, 1)
	writeCompactTestEntry(t, &entries, 1, tableEntryCompact|tableEntryComplex|uint16(AttrTypeIntDec)<<8, 42)
	writeTestResourceEntry(t, &entries, 2, 0)
	// OFFSET16 type, which aapt2 emits alongside compact entries; offsets in units of 4 bytes.
	chunk := typeChunkEntries(t, tableTypeFlagOffset16, 3, leBytes(t, []uint16{0, 2, 4, 0}), entries.Bytes())
	if err := table.parseType(bytes.NewReader(chunk[8:]), pkg, group, chunk, testTypeHeaderLen); err != nil {
		t.Fatalf("parseType: %v", err)
	}

	tests := []struct {
		entry uint32
		key   string
		typ   AttrType
		str   string
	}{
		{0, "first", AttrTypeString, "one"},
		{1, "second", AttrTypeIntDec, "42"}, // complex bit set, but compact wins
		{2, "third", AttrTypeString, "zero"},
	}
	for _, tc := range tests {
		got, err := table.getEntryConfigs(group, 0, tc.entry, 1)
		if err != nil {
			t.Fatalf("entry %d: %v", tc.entry, err)
		}
		e := got[0]
		if e.Key != tc.key || e.GetValue().Type() != tc.typ || e.size != 8 || e.IsComplex() {
			t.Errorf("entry %d: key=%q type=%v size=%d complex=%v", tc.entry, e.Key, e.GetValue().Type(), e.size, e.IsComplex())
		}
		if s, err := e.GetValue().String(); err != nil || s != tc.str {
			t.Errorf("entry %d: value %q, %v; want %q", tc.entry, s, err, tc.str)
		}
	}
}

// listTestTable returns a table with two strings and an empty group for the given package id.
// The package has types named "string", "attr" and "layout" (type ids 1 to 3) and keys "k0" and "k1".
func listTestTable(pkgId uint32) (*ResourceTable, *packageGroup, *resourcePackage) {
	pkg := &resourcePackage{
		Name:        "com.example",
		typeStrings: stringTable{strings: []string{"string", "attr", "layout"}},
		keyStrings:  stringTable{strings: []string{"k0", "k1"}},
	}
	group := &packageGroup{types: map[uint8][]resourceTypeSpec{}}
	table := &ResourceTable{
		mainStrings: stringTable{strings: []string{"first.xml", "second.xml"}},
		packages:    map[uint32]*packageGroup{pkgId: group},
	}
	return table, group, pkg
}

// addListTestSpec parses a type spec chunk body for typeId declaring the given number of entries.
func addListTestSpec(t *testing.T, table *ResourceTable, group *packageGroup, pkg *resourcePackage, typeId uint8, entries int) {
	t.Helper()
	var b bytes.Buffer
	writeValue(t, &b, typeId)
	writeValue(t, &b, uint8(0))  // res0
	writeValue(t, &b, uint16(0)) // res1
	writeValue(t, &b, uint32(entries))
	b.Write(make([]byte, entries*4))
	if err := table.parseTypeSpec(&io.LimitedReader{R: &b, N: int64(b.Len())}, pkg, group); err != nil {
		t.Fatalf("parseTypeSpec: %v", err)
	}
}

func addListTestType(t *testing.T, table *ResourceTable, group *packageGroup, pkg *resourcePackage, typeId uint8, chunk []byte) {
	t.Helper()
	chunk[8] = typeId // typeChunkEntries always writes type id 1
	if err := table.parseType(bytes.NewReader(chunk[8:]), pkg, group, chunk, testTypeHeaderLen); err != nil {
		t.Fatalf("parseType: %v", err)
	}
}

// listEntries returns what ForEachEntry visits as "<resId> <type>/<key>=<value>", with "-" for a nil
// entry and " err=<message>" appended when the callback got an error.
func listEntries(t *testing.T, table *ResourceTable, config ResourceConfigOption) []string {
	t.Helper()
	var got []string
	err := table.ForEachEntry(config, func(resId uint32, e *ResourceEntry, err error) error {
		s := fmt.Sprintf("%08x -", resId)
		if e != nil {
			val, _ := e.GetValue().String()
			s = fmt.Sprintf("%08x %s/%s=%s", resId, e.ResourceType, e.Key, val)
		}
		if err != nil {
			s += " err=" + err.Error()
		}
		got = append(got, s)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// listTestTwoPackages builds packages 0x7f and 0x01:
//   - 0x7f type 1: two entries in two configs, the second one defines only entry 1
//   - 0x01 type 1: three specs of 1, 3 and 1 entries (the walk must use the longest), entry 1 is empty
//   - 0x01 type 2 is absent
//   - 0x01 type 3: two entries in the spec, but the type chunk declares four
func listTestTwoPackages(t *testing.T) *ResourceTable {
	table, group7f, pkg := listTestTable(0x7f)
	addListTestSpec(t, table, group7f, pkg, 1, 2)
	addListTestType(t, table, group7f, pkg, 1, typeChunk(t, 0, 2, leBytes(t, []uint32{16, 0})))
	addListTestType(t, table, group7f, pkg, 1, typeChunk(t, 0, 2, leBytes(t, []uint32{math.MaxUint32, 16})))

	group1 := &packageGroup{types: map[uint8][]resourceTypeSpec{}}
	table.packages[1] = group1
	addListTestSpec(t, table, group1, pkg, 1, 1)
	addListTestSpec(t, table, group1, pkg, 1, 3)
	addListTestSpec(t, table, group1, pkg, 1, 1)
	addListTestType(t, table, group1, pkg, 1, typeChunk(t, 0, 3, leBytes(t, []uint32{0, math.MaxUint32, 16})))
	addListTestSpec(t, table, group1, pkg, 3, 2)
	addListTestType(t, table, group1, pkg, 3, typeChunk(t, 0, 4, leBytes(t, []uint32{0, 16, 0, 16})))
	return table
}

func TestForEachEntryOrder(t *testing.T) {
	table := listTestTwoPackages(t)

	tests := []struct {
		config ResourceConfigOption
		want   []string
	}{
		{ConfigFirst, []string{
			"01010000 string/k0=first.xml",
			"01010002 string/k1=second.xml",
			"01030000 layout/k0=first.xml",
			"01030001 layout/k1=second.xml",
			"7f010000 string/k1=second.xml",
			"7f010001 string/k0=first.xml",
		}},
		{ConfigLast, []string{
			"01010000 string/k0=first.xml",
			"01010002 string/k1=second.xml",
			"01030000 layout/k0=first.xml",
			"01030001 layout/k1=second.xml",
			"7f010000 string/k1=second.xml",
			"7f010001 string/k1=second.xml", // from the second config
		}},
	}
	for _, tc := range tests {
		// Map iteration order is random, a missing sort of the package ids would only show up sometimes.
		for range 16 {
			if got := listEntries(t, table, tc.config); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("config %d: got\n%s\nwant\n%s", tc.config, strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		}
	}
}

// Ids on and past the limits of a resource id: entry 0xFFFF of package 0xFF is the last visited id, a spec
// with more entries would leak the entry index into the type byte, and a package id above 0xFF would wrap
// into the package byte and visit package 0xFF again.
func TestForEachEntryIdBounds(t *testing.T) {
	table, group, pkg := listTestTable(0xff)
	addListTestSpec(t, table, group, pkg, 1, 0x10001)
	indexes := make([]uint32, 0x10000)
	for i := range indexes {
		indexes[i] = math.MaxUint32
	}
	indexes[0], indexes[0xffff] = 0, 16
	addListTestType(t, table, group, pkg, 1, typeChunk(t, 0, 0x10000, leBytes(t, indexes)))
	wrapped := &packageGroup{types: map[uint8][]resourceTypeSpec{}}
	table.packages[0x1ff] = wrapped
	addListTestSpec(t, table, wrapped, pkg, 1, 0x10000)

	want := []string{"ff010000 string/k0=first.xml", "ff01ffff string/k1=second.xml"}
	if got := listEntries(t, table, ConfigFirst); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestForEachEntryStopsOnError(t *testing.T) {
	table := listTestTwoPackages(t)
	stop := errors.New("stop")

	calls := 0
	err := table.ForEachEntry(ConfigFirst, func(resId uint32, e *ResourceEntry, err error) error {
		calls++
		if calls == 2 {
			return stop
		}
		return nil
	})
	if err != stop || calls != 2 {
		t.Fatalf("got err %v after %d calls, want the callback error after 2 calls", err, calls)
	}
}

func TestForEachEntryMalformed(t *testing.T) {
	table, group, pkg := listTestTable(1)
	addListTestSpec(t, table, group, pkg, 1, 3)

	// The package has two keys, so the entries with key index 5 fail to parse.
	var first, second bytes.Buffer
	writeTestResourceEntry(t, &first, 5, 0)
	writeTestResourceEntry(t, &first, 0, 0)
	writeTestResourceEntry(t, &second, 1, 1)
	addListTestType(t, table, group, pkg, 1, typeChunkEntries(t, 0, 3, leBytes(t, []uint32{0, 16, 0}), first.Bytes()))
	addListTestType(t, table, group, pkg, 1, typeChunkEntries(t, 0, 3, leBytes(t, []uint32{0, math.MaxUint32, math.MaxUint32}), second.Bytes()))

	const parseErr = "Invalid keyString: String with idx 5 not found!"
	want := []string{
		"01010000 string/k1=second.xml err=" + parseErr, // malformed in the first config, fine in the second
		"01010001 string/k0=first.xml",
		"01010002 - err=" + parseErr, // malformed in every config
	}
	if got := listEntries(t, table, ConfigFirst); !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	e, err := table.GetResourceEntry(0x01010002)
	if e != nil || err == nil || err.Error() != parseErr {
		t.Errorf("GetResourceEntry: %v, %v; want the parse error", e, err)
	}
}

func TestStrings(t *testing.T) {
	table := &ResourceTable{mainStrings: stringTable{strings: []string{"a", "b"}}}

	got := table.Strings()
	if !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("got %q", got)
	}

	got[0] = "changed"
	if s := table.mainStrings.strings[0]; s != "a" {
		t.Errorf("the table string changed to %q after modifying the returned slice", s)
	}

	if n := len((&ResourceTable{}).Strings()); n != 0 {
		t.Errorf("empty table has %d strings", n)
	}
}

// typeChunk builds a whole ResTable_type chunk followed by two resource entries
// (key/string index 0 and 1). The index table starts right after the header and
// entriesStart points just behind it.
func typeChunk(t *testing.T, flags uint8, entryCount uint32, indexes []byte) []byte {
	t.Helper()

	var entries bytes.Buffer
	writeTestResourceEntry(t, &entries, 0, 0)
	writeTestResourceEntry(t, &entries, 1, 1)
	return typeChunkEntries(t, flags, entryCount, indexes, entries.Bytes())
}

// typeChunkEntries is typeChunk with the given entries data instead of the two default entries.
func typeChunkEntries(t *testing.T, flags uint8, entryCount uint32, indexes, entries []byte) []byte {
	t.Helper()

	var b bytes.Buffer
	writeChunkHeader(&b, chunkTableType, testTypeHeaderLen, uint32(testTypeHeaderLen+len(indexes)+len(entries)))
	writeValue(t, &b, uint8(1)) // id
	writeValue(t, &b, flags)
	writeValue(t, &b, uint16(0)) // res1
	writeValue(t, &b, entryCount)
	writeValue(t, &b, uint32(testTypeHeaderLen+len(indexes)))
	writeValue(t, &b, uint32(testTypeConfigLen))
	b.Write(make([]byte, testTypeConfigLen-4))
	b.Write(indexes)
	b.Write(entries)
	return b.Bytes()
}

func writeCompactTestEntry(t *testing.T, b *bytes.Buffer, key, flags uint16, data uint32) {
	t.Helper()
	writeValue(t, b, key)
	writeValue(t, b, flags)
	writeValue(t, b, data)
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

func TestResourceValueStringIntDecIsSigned(t *testing.T) {
	tests := []struct {
		data uint32
		want string
	}{
		{0, "0"},
		{42, "42"},
		{math.MaxInt32, "2147483647"},
		{0xFFFFFFFF, "-1"},
		{0x80000000, "-2147483648"},
	}
	for _, tc := range tests {
		v := &ResourceValue{dataType: AttrTypeIntDec, data: tc.data}
		if got, err := v.String(); err != nil || got != tc.want {
			t.Errorf("IntDec 0x%x: got %q, %v; want %q", tc.data, got, err, tc.want)
		}
	}
}

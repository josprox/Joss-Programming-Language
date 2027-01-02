package native_test

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func flateCompress(t *testing.T, data []byte, level int) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, level)
	if err != nil {
		t.Fatalf("flate.NewWriter(%d): %v", level, err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatalf("flate.Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("flate.Close: %v", err)
	}
	return buf.Bytes()
}

func gzipCompress(t *testing.T, data []byte, level int, extra, name, comment string, addFHCRC bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := gzip.NewWriterLevel(&buf, level)
	if err != nil {
		t.Fatalf("gzip.NewWriterLevel(%d): %v", level, err)
	}
	if extra != "" {
		w.Extra = []byte(extra)
	}
	if name != "" {
		w.Name = name
	}
	if comment != "" {
		w.Comment = comment
	}
	if _, err := w.Write(data); err != nil {
		t.Fatalf("gzip.Write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("gzip.Close: %v", err)
	}
	raw := buf.Bytes()
	if !addFHCRC {
		return raw
	}
	pos := 10
	flg := raw[3]
	if flg&4 != 0 {
		xlen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
		pos += 2 + xlen
	}
	if flg&8 != 0 {
		for raw[pos] != 0 {
			pos++
		}
		pos++
	}
	if flg&16 != 0 {
		for raw[pos] != 0 {
			pos++
		}
		pos++
	}
	out := make([]byte, 0, len(raw)+2)
	out = append(out, raw[:pos]...)
	out[3] |= 2
	hcrc := crc32.ChecksumIEEE(out) & 0xFFFF
	out = append(out, byte(hcrc), byte(hcrc>>8))
	out = append(out, raw[pos:]...)
	return out
}

func TestNativeDeflateAndGzipPure(t *testing.T) {
	type testCase struct {
		name     string
		payload  []byte
		flateLvl int
		extra    string
		fname    string
		comment  string
		addFHCRC bool
	}

	allBytes := make([]byte, 256)
	for i := range allBytes {
		allBytes[i] = byte(i)
	}

	binaryPattern := []byte{'J', 0x00, 'O', 'S', 'S', 0xFF, 0x00, 0x7F, 0x80, '\n', '\r', 0x00}
	boundary128 := bytes.Repeat([]byte("abcd0123\x00XYZ!@#\n"), 8)[:128]
	pat4096 := []byte("<div class=\"card\"><h2>Hello</h2><p>Joss Native</p></div>\n")
	boundary4096 := bytes.Repeat(pat4096, 4096/len(pat4096)+1)[:4096]
	pat65536 := []byte("body{margin:0;padding:0;color:#112233}\n# Title\n\n- item one\n- item two\n\x00")
	boundary65536 := bytes.Repeat(pat65536, 65536/len(pat65536)+1)[:65536]

	cases := []testCase{
		{name: "empty_best", payload: []byte{}, flateLvl: flate.BestCompression},
		{name: "empty_stored", payload: []byte{}, flateLvl: flate.NoCompression},
		{name: "size_1", payload: []byte{'Z'}, flateLvl: flate.BestCompression},
		{name: "crc_vector", payload: []byte("123456789"), flateLvl: flate.BestCompression},
		{name: "short_text", payload: []byte("hello world"), flateLvl: flate.BestCompression},
		{name: "repetitive_html", payload: []byte(strings.Repeat("<section class=\"hero\"><h1>Joss</h1><p>Fast native web.</p></section>", 25)), flateLvl: flate.BestCompression},
		{name: "repetitive_md_css", payload: []byte(strings.Repeat("# Header\n\n```css\n.btn { display: flex; gap: 8px; }\n```\n", 20)), flateLvl: flate.BestCompression},
		{name: "binary_256", payload: allBytes, flateLvl: flate.BestCompression},
		{name: "binary_nul_stored", payload: bytes.Repeat(binaryPattern, 30), flateLvl: flate.NoCompression},
		{name: "binary_nul_best", payload: bytes.Repeat(binaryPattern, 200), flateLvl: flate.BestCompression},
		{name: "size_128", payload: boundary128, flateLvl: flate.BestCompression},
		{name: "size_4096", payload: boundary4096, flateLvl: flate.BestCompression},
		{name: "size_65536", payload: boundary65536, flateLvl: flate.BestCompression},
		{
			name:     "gzip_optional_headers",
			payload:  []byte(strings.Repeat("GZIP-HEADER-OPTIONS-\x00-TEST-", 16)),
			flateLvl: flate.BestCompression,
			extra:    "EX\x00TRA",
			fname:    "payload.bin",
			comment:  "rfc1952 optional header fields",
			addFHCRC: true,
		},
	}

	dir := t.TempDir()
	var joss strings.Builder
	var wantOut strings.Builder

	joss.WriteString("public func main(): int {\n")
	for i, tc := range cases {
		flateBytes := flateCompress(t, tc.payload, tc.flateLvl)
		gzipBytes := gzipCompress(t, tc.payload, gzip.BestCompression, tc.extra, tc.fname, tc.comment, tc.addFHCRC)
		wantCRC := crc32.ChecksumIEEE(tc.payload)
		wantB64 := base64.StdEncoding.EncodeToString(tc.payload)

		origFile := fmt.Sprintf("case_%d.orig", i)
		flateFile := fmt.Sprintf("case_%d.flate", i)
		gzipFile := fmt.Sprintf("case_%d.gzip", i)
		if err := os.WriteFile(filepath.Join(dir, origFile), tc.payload, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, flateFile), flateBytes, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, gzipFile), gzipBytes, 0600); err != nil {
			t.Fatal(err)
		}

		fmt.Fprintf(&joss, `    string $orig_%d = strval(file_get_contents(%q))
    string $flate_%d = strval(file_get_contents(%q))
    string $gzip_%d = strval(file_get_contents(%q))
    guard (__joss_crc32($orig_%d) == %d) : { return %d }
    string $dec_flate_%d = __joss_deflate_decompress($flate_%d)
    string $dec_gzip_%d = __joss_gzip_decompress($gzip_%d)
    guard (__joss_view_size($dec_flate_%d) == %d && __joss_crc32($dec_flate_%d) == %d) : { return %d }
    guard (__joss_view_size($dec_gzip_%d) == %d && __joss_crc32($dec_gzip_%d) == %d) : { return %d }
    echo %q . ":" . base64_encode($dec_flate_%d)
    echo %q . ":" . base64_encode($dec_gzip_%d)
`,
			i, origFile,
			i, flateFile,
			i, gzipFile,
			i, wantCRC, 10+i*4,
			i, i,
			i, i,
			i, len(tc.payload), i, wantCRC, 11+i*4,
			i, len(tc.payload), i, wantCRC, 12+i*4,
			tc.name+"_flate", i,
			tc.name+"_gzip", i,
		)
		wantOut.WriteString(tc.name + "_flate:" + wantB64 + "\n")
		wantOut.WriteString(tc.name + "_gzip:" + wantB64 + "\n")
	}

	// Negative/corruption test cases (strict rejection).
	validGzip := gzipCompress(t, []byte("Joss GZIP verification payload"), gzip.BestCompression, "EX", "a.txt", "cm", true)

	badCRC := append([]byte(nil), validGzip...)
	badCRC[len(badCRC)-8] ^= 0x01

	badISIZE := append([]byte(nil), validGzip...)
	badISIZE[len(badISIZE)-1] ^= 0x01

	truncHeader := validGzip[:9]
	truncPayload := validGzip[:len(validGzip)-10]
	truncTrailer := validGzip[:len(validGzip)-1]

	badMagic := append([]byte(nil), validGzip...)
	badMagic[1] = 0x8C

	badFlags := append([]byte(nil), validGzip...)
	badFlags[3] |= 0xE0

	validFlate := flateCompress(t, []byte("hello world"), flate.BestCompression)
	truncFlate := validFlate[:len(validFlate)-1]
	trailingFlate := append(append([]byte(nil), validFlate...), 0x00)
	badBtypeFlate := []byte{0x06} // BFINAL=0, BTYPE=11
	badStoredNLEN := []byte{0x01, 0x02, 0x00, 0x00, 0x00, 0x41, 0x42}
	truncStored := []byte{0x01, 0x04, 0x00, 0xFB, 0xFF, 0x41, 0x42}

	badGzipCases := []struct {
		name string
		data []byte
	}{
		{"gzip_empty", []byte{}},
		{"gzip_bad_crc", badCRC},
		{"gzip_bad_isize", badISIZE},
		{"gzip_trunc_header", truncHeader},
		{"gzip_trunc_payload", truncPayload},
		{"gzip_trunc_trailer", truncTrailer},
		{"gzip_bad_magic", badMagic},
		{"gzip_bad_flags", badFlags},
	}

	for i, bc := range badGzipCases {
		fname := fmt.Sprintf("bad_gzip_%d.bin", i)
		if err := os.WriteFile(filepath.Join(dir, fname), bc.data, 0600); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&joss, `    bool $rejected_gz_%d = false
    try {
        __joss_gzip_decompress(strval(file_get_contents(%q)))
    } catch ($err_gz_%d) {
        $rejected_gz_%d = true
    }
    guard ($rejected_gz_%d) : { return %d }
`, i, fname, i, i, i, 200+i)
	}

	badFlateCases := []struct {
		name string
		data []byte
	}{
		{"flate_empty", []byte{}},
		{"flate_trunc", truncFlate},
		{"flate_trailing", trailingFlate},
		{"flate_bad_btype", badBtypeFlate},
		{"flate_bad_stored_nlen", badStoredNLEN},
		{"flate_trunc_stored", truncStored},
	}

	for i, bf := range badFlateCases {
		fname := fmt.Sprintf("bad_flate_%d.bin", i)
		if err := os.WriteFile(filepath.Join(dir, fname), bf.data, 0600); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&joss, `    bool $rejected_fl_%d = false
    try {
        __joss_deflate_decompress(strval(file_get_contents(%q)))
    } catch ($err_fl_%d) {
        $rejected_fl_%d = true
    }
    guard ($rejected_fl_%d) : { return %d }
`, i, fname, i, i, i, 300+i)
	}

	joss.WriteString("    echo \"ALL_PURE_DEFLATE_GZIP_OK\"\n    return 0\n}\n")
	wantOut.WriteString("ALL_PURE_DEFLATE_GZIP_OK\n")

	if err := os.WriteFile(filepath.Join(dir, "main.joss"), []byte(joss.String()), 0600); err != nil {
		t.Fatal(err)
	}

	gotOut, gotErr := jitAndAOTStreams(t, wbBuildJossCLI(t), dir)
	if gotErr != "" {
		t.Fatalf("unexpected stderr: %q", gotErr)
	}
	if gotOut != wantOut.String() {
		t.Fatalf("output mismatch:\ngot:\n%s\nwant:\n%s", gotOut, wantOut.String())
	}
}

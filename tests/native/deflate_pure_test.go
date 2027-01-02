package native_test

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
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

func incompressibleBinaryWithNul(seed uint32, length int) []byte {
	out := make([]byte, length)
	x := seed
	for i := 0; i < length; i++ {
		if i%64 == 7 {
			out[i] = 0x00
			continue
		}
		x = x*1664525 + 1013904223
		out[i] = byte(x >> 24)
	}
	// Ensure at least a couple explicit NUL bytes near head and tail.
	if length > 10 {
		out[0] = 0x89
		out[4] = 0x00
		out[length-1] = 0x00
	}
	return out
}

func TestNativeEmbeddedAssetsGzipAndBinarySearch(t *testing.T) {
	t.Setenv("JOSS_HOT_RELOAD_URL", "")

	type assetSpec struct {
		diskPath string
		aliases  []string
		raw      []byte
		expectGz bool
	}

	specs := []assetSpec{
		{
			diskPath: "public/index.html",
			aliases:  []string{"index.html", "/index.html"},
			raw:      []byte(strings.Repeat("<!doctype html><html><body><h1>Joss Index</h1><p>Embedded asset compression test.</p></body></html>\n", 8)),
			expectGz: true,
		},
		{
			diskPath: "public/about.html",
			aliases:  []string{"about.html", "/about.html"},
			raw:      []byte(strings.Repeat("<main><article><h2>About Joss</h2><p>Fast native HTTP asset delivery.</p></article></main>\n", 8)),
			expectGz: true,
		},
		{
			diskPath: "public/docs/guide.md",
			aliases:  []string{"docs/guide.md", "/docs/guide.md"},
			raw:      []byte(strings.Repeat("# User Guide\n\n- Install Joss\n- Run `joss build`\n- Serve embedded assets fast.\n\n", 10)),
			expectGz: true,
		},
		{
			diskPath: "public/docs/api.md",
			aliases:  []string{"docs/api.md", "/docs/api.md"},
			raw:      []byte(strings.Repeat("## API Reference\n\n`GET /api/status` returns JSON status payload.\n\n", 10)),
			expectGz: true,
		},
		{
			diskPath: "assets/css/app.css",
			aliases:  []string{"assets/css/app.css", "/assets/css/app.css"},
			raw:      []byte(strings.Repeat(".card{display:flex;flex-direction:column;gap:12px;padding:16px;border-radius:8px}\n", 10)),
			expectGz: true,
		},
		{
			diskPath: "assets/css/theme.css",
			aliases:  []string{"assets/css/theme.css", "/assets/css/theme.css"},
			raw:      []byte(strings.Repeat(":root{--bg:#0f172a;--fg:#f8fafc;--accent:#38bdf8}.btn{background:var(--accent)}\n", 8)),
			expectGz: true,
		},
		{
			diskPath: "assets/css/layout.css",
			aliases:  []string{"assets/css/layout.css", "/assets/css/layout.css"},
			raw:      []byte(strings.Repeat(".compiled-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:1rem}\n", 8)),
			expectGz: true,
		},
		{
			diskPath: "assets/js/bundle.js",
			aliases:  []string{"assets/js/bundle.js", "/assets/js/bundle.js"},
			raw:      []byte(strings.Repeat("export function greet(name){return `Hello ${name} from Joss native assets`;}\n", 8)),
			expectGz: true,
		},
		{
			diskPath: "assets/data/manifest.json",
			aliases:  []string{"assets/data/manifest.json", "/assets/data/manifest.json"},
			raw:      []byte(strings.Repeat(`{"name":"joss-app","version":"1.0.0","features":["gzip","binary-search","native"]}`+"\n", 8)),
			expectGz: true,
		},
		{
			diskPath: "assets/img/hero.svg",
			aliases:  []string{"assets/img/hero.svg", "/assets/img/hero.svg"},
			raw:      []byte(strings.Repeat(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><rect width="120" height="120" fill="#0ea5e9"/></svg>`+"\n", 6)),
			expectGz: true,
		},
		{
			diskPath: "public/robots.txt",
			aliases:  []string{"robots.txt", "/robots.txt"},
			raw:      []byte("User-agent: *\nDisallow:\n"),
			expectGz: false,
		},
		{
			diskPath: "public/tiny.css",
			aliases:  []string{"tiny.css", "/tiny.css"},
			raw:      []byte("a{color:#0ea5e9}"),
			expectGz: false,
		},
		{
			diskPath: "public/favicon.ico",
			aliases:  []string{"favicon.ico", "/favicon.ico"},
			raw:      incompressibleBinaryWithNul(0x13579BDF, 512),
			expectGz: false,
		},
		{
			diskPath: "assets/img/logo.png",
			aliases:  []string{"assets/img/logo.png", "/assets/img/logo.png"},
			raw:      incompressibleBinaryWithNul(0x2468ACE0, 512),
			expectGz: false,
		},
	}

	if len(specs) < 12 {
		t.Fatalf("expected >= 12 embedded assets, got %d", len(specs))
	}

	dir := t.TempDir()
	byAlias := make(map[string]assetSpec, len(specs)*2)

	for _, sp := range specs {
		gz := gzipCompress(t, sp.raw, gzip.BestCompression, "", "", "", false)
		if sp.expectGz {
			if len(sp.raw) < 128 || len(gz)*100 > len(sp.raw)*85 {
				t.Fatalf("compressible fixture %s failed compression assumption (raw=%d, gz=%d)", sp.diskPath, len(sp.raw), len(gz))
			}
		} else if len(sp.raw) >= 128 {
			if bytes.IndexByte(sp.raw, 0) < 0 {
				t.Fatalf("incompressible fixture %s missing NUL byte", sp.diskPath)
			}
			if len(gz)*100 <= len(sp.raw)*85 {
				t.Fatalf("incompressible fixture %s unexpectedly compressed (raw=%d, gz=%d)", sp.diskPath, len(sp.raw), len(gz))
			}
		}
		fullPath := filepath.Join(dir, filepath.FromSlash(sp.diskPath))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullPath, sp.raw, 0600); err != nil {
			t.Fatal(err)
		}
		for _, alias := range sp.aliases {
			byAlias[alias] = sp
		}
	}

	var joss strings.Builder
	joss.WriteString("public func main(): int {\n")
	checkIdx := 0
	for _, sp := range specs {
		wantCRC := crc32.ChecksumIEEE(sp.raw)
		for _, alias := range sp.aliases {
			checkIdx++
			fmt.Fprintf(&joss, `    string $plain_%d = __joss_get_embedded_asset(%q)
    guard (__joss_view_size($plain_%d) == %d && __joss_crc32($plain_%d) == %d) : { return %d }
    echo "PLAIN|%s|" . base64_encode($plain_%d)
    string $gz_%d = __joss_get_embedded_asset_gz(%q)
`,
				checkIdx, alias,
				checkIdx, len(sp.raw), checkIdx, wantCRC, 10+checkIdx*2,
				alias, checkIdx,
				checkIdx, alias,
			)
			if sp.expectGz {
				fmt.Fprintf(&joss, `    guard ($gz_%d != "") : { return %d }
    string $un_%d = __joss_gzip_decompress($gz_%d)
    guard (__joss_view_size($un_%d) == %d && __joss_crc32($un_%d) == %d) : { return %d }
    echo "GZ|%s|" . base64_encode($gz_%d)
`,
					checkIdx, 11+checkIdx*2,
					checkIdx, checkIdx,
					checkIdx, len(sp.raw), checkIdx, wantCRC, 11+checkIdx*2,
					alias, checkIdx,
				)
			} else {
				fmt.Fprintf(&joss, `    guard ($gz_%d == "") : { return %d }
    echo "NOGZ|%s"
`,
					checkIdx, 11+checkIdx*2,
					alias,
				)
			}
		}
	}

	misses := []string{"", "/", "/absent.txt", "absent.css", "/public/index.html", "/zzzz.html", "0000.txt"}
	for i, miss := range misses {
		fmt.Fprintf(&joss, `    guard (__joss_get_embedded_asset(%q) == "") : { return %d }
    guard (__joss_get_embedded_asset_gz(%q) == "") : { return %d }
`, miss, 200+i*2, miss, 201+i*2)
	}

	joss.WriteString("    echo \"EMBEDDED_ASSETS_GZIP_BSEARCH_OK\"\n    return 0\n}\n")
	if err := os.WriteFile(filepath.Join(dir, "main.joss"), []byte(joss.String()), 0600); err != nil {
		t.Fatal(err)
	}

	gotOut, gotErr := jitAndAOTStreams(t, wbBuildJossCLI(t), dir)
	if gotErr != "" {
		t.Fatalf("unexpected stderr: %q", gotErr)
	}

	lines := strings.Split(strings.TrimSpace(gotOut), "\n")
	seenPlain := make(map[string]bool, len(byAlias))
	seenGz := make(map[string]bool, len(byAlias))
	sawSentinel := false

	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		if line == "EMBEDDED_ASSETS_GZIP_BSEARCH_OK" {
			sawSentinel = true
			continue
		}
		parts := strings.SplitN(line, "|", 3)
		if len(parts) < 2 {
			t.Fatalf("unexpected output line: %q", line)
		}
		kind, alias := parts[0], parts[1]
		sp, ok := byAlias[alias]
		if !ok {
			t.Fatalf("unexpected alias in output: %q", alias)
		}
		switch kind {
		case "PLAIN":
			if len(parts) != 3 {
				t.Fatalf("malformed PLAIN line: %q", line)
			}
			rawGot, err := base64.StdEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatalf("base64 decode PLAIN(%s): %v", alias, err)
			}
			if !bytes.Equal(rawGot, sp.raw) {
				t.Fatalf("PLAIN(%s) byte mismatch: got %d bytes, want %d bytes", alias, len(rawGot), len(sp.raw))
			}
			seenPlain[alias] = true
		case "GZ":
			if !sp.expectGz || len(parts) != 3 {
				t.Fatalf("unexpected GZ line for %s: %q", alias, line)
			}
			gzGot, err := base64.StdEncoding.DecodeString(parts[2])
			if err != nil {
				t.Fatalf("base64 decode GZ(%s): %v", alias, err)
			}
			gr, err := gzip.NewReader(bytes.NewReader(gzGot))
			if err != nil {
				t.Fatalf("gzip.NewReader(%s): %v", alias, err)
			}
			unzipped, err := io.ReadAll(gr)
			_ = gr.Close()
			if err != nil {
				t.Fatalf("gunzip(%s): %v", alias, err)
			}
			if !bytes.Equal(unzipped, sp.raw) {
				t.Fatalf("gunzip(GZ(%s)) mismatch: got %d bytes, want %d bytes", alias, len(unzipped), len(sp.raw))
			}
			seenGz[alias] = true
		case "NOGZ":
			if sp.expectGz {
				t.Fatalf("expected compressed asset for %s, got NOGZ", alias)
			}
			seenGz[alias] = true
		default:
			t.Fatalf("unknown output tag %q in line %q", kind, line)
		}
	}

	if !sawSentinel {
		t.Fatalf("missing completion sentinel in output:\n%s", gotOut)
	}
	if len(seenPlain) != len(byAlias) {
		t.Fatalf("verified %d plain aliases, want %d", len(seenPlain), len(byAlias))
	}
	if len(seenGz) != len(byAlias) {
		t.Fatalf("verified %d gz/nogz aliases, want %d", len(seenGz), len(byAlias))
	}

	t.Run("HttpPassthrough", func(t *testing.T) {
		httpSource := `public func main(): int {
    string $r1 = HttpServer::handle("GET /index.html HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: br, gzip;q=0.8\r\n\r\n")
    string $r2 = HttpServer::handle("GET /index.html HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: deflate, gzip;q=0\r\n\r\n")
    string $r3 = HttpServer::handle("GET /index.html HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip; q=0.000\r\n\r\n")
    string $r4 = HttpServer::handle("GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
    string $r5 = HttpServer::handle("GET /robots.txt HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n")
    string $r6 = HttpServer::handle("GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\n\r\n")
    echo "R1|" . base64_encode($r1)
    echo "R2|" . base64_encode($r2)
    echo "R3|" . base64_encode($r3)
    echo "R4|" . base64_encode($r4)
    echo "R5|" . base64_encode($r5)
    echo "R6|" . base64_encode($r6)
    return 0
}
`
		if err := os.WriteFile(filepath.Join(dir, "main.joss"), []byte(httpSource), 0600); err != nil {
			t.Fatal(err)
		}
		httpOut, httpErr := jitAndAOTStreams(t, wbBuildJossCLI(t), dir)
		if httpErr != "" {
			t.Fatalf("unexpected stderr: %q", httpErr)
		}
		responses := make(map[string]string, 6)
		for _, line := range strings.Split(strings.TrimSpace(httpOut), "\n") {
			line = strings.TrimRight(line, "\r")
			parts := strings.SplitN(line, "|", 2)
			if len(parts) != 2 {
				continue
			}
			rawResp, err := base64.StdEncoding.DecodeString(parts[1])
			if err != nil {
				t.Fatalf("decode %s: %v", parts[0], err)
			}
			responses[parts[0]] = string(rawResp)
		}
		splitResp := func(tag string) (string, []byte) {
			resp, ok := responses[tag]
			if !ok {
				t.Fatalf("missing response %s in:\n%s", tag, httpOut)
			}
			idx := strings.Index(resp, "\r\n\r\n")
			if idx < 0 {
				t.Fatalf("missing header/body separator in %s: %q", tag, resp)
			}
			return resp[:idx], []byte(resp[idx+4:])
		}

		h1, b1 := splitResp("R1")
		if !strings.Contains(h1, "Content-Encoding: gzip\r\nVary: Accept-Encoding") {
			t.Fatalf("R1 missing gzip/vary headers:\n%s", h1)
		}
		gr, err := gzip.NewReader(bytes.NewReader(b1))
		if err != nil {
			t.Fatalf("R1 gzip.NewReader: %v", err)
		}
		un1, err := io.ReadAll(gr)
		_ = gr.Close()
		if err != nil {
			t.Fatalf("R1 gunzip: %v", err)
		}
		if !bytes.Equal(un1, specs[0].raw) {
			t.Fatalf("R1 gunzipped body mismatch: got %d bytes, want %d", len(un1), len(specs[0].raw))
		}

		for _, tag := range []string{"R2", "R3", "R4"} {
			h, b := splitResp(tag)
			if strings.Contains(h, "Content-Encoding: gzip") {
				t.Fatalf("%s unexpectedly sent Content-Encoding: gzip:\n%s", tag, h)
			}
			if !bytes.Equal(b, specs[0].raw) {
				t.Fatalf("%s plain body mismatch: got %d bytes, want %d", tag, len(b), len(specs[0].raw))
			}
		}

		h5, b5 := splitResp("R5")
		if strings.Contains(h5, "Content-Encoding: gzip") || !bytes.Equal(b5, specs[10].raw) {
			t.Fatalf("R5 small asset mismatch: headers=%q bodyLen=%d", h5, len(b5))
		}
		h6, b6 := splitResp("R6")
		if strings.Contains(h6, "Content-Encoding: gzip") || !bytes.Equal(b6, specs[12].raw) {
			t.Fatalf("R6 incompressible binary mismatch: headers=%q bodyLen=%d", h6, len(b6))
		}
	})
}

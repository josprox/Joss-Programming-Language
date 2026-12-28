package native_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNativeHttpClientPutBinaryNoDuplicateContentLength(t *testing.T) {
	payload := []byte{
		0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n',
		0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R',
		0x00, 0xff, 0x80, 0x7f, 0x01, 0x02, 0x03, 0x04,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	type captureResult struct {
		raw []byte
		err error
	}
	ch := make(chan captureResult, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			ch <- captureResult{err: err}
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		raw, err := io.ReadAll(conn)
		if err != nil && !strings.Contains(err.Error(), "timeout") {
			ch <- captureResult{raw: raw, err: err}
			return
		}
		ch <- captureResult{raw: raw}
	}()

	// Wait with a proper HTTP reader so the client receives 200 OK immediately.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen2: %v", err)
	}
	defer ln2.Close()
	go func() {
		conn, err := ln2.Accept()
		if err != nil {
			ch <- captureResult{err: err}
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		var buf bytes.Buffer
		tmp := make([]byte, 4096)
		headerEnd := -1
		contentLen := 0
		for {
			n, rerr := conn.Read(tmp)
			if n > 0 {
				buf.Write(tmp[:n])
				data := buf.Bytes()
				if headerEnd < 0 {
					if idx := bytes.Index(data, []byte("\r\n\r\n")); idx >= 0 {
						headerEnd = idx + 4
						for _, line := range strings.Split(string(data[:idx]), "\r\n") {
							if strings.HasPrefix(strings.ToLower(line), "content-length:") {
								val := strings.TrimSpace(line[len("content-length:"):])
								if parsed, perr := strconv.Atoi(val); perr == nil {
									contentLen = parsed
								}
							}
						}
					}
				}
				if headerEnd >= 0 && len(data)-headerEnd >= contentLen {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
		ch <- captureResult{raw: buf.Bytes()}
	}()

	cli := wbBuildJossCLI(t)
	dir := t.TempDir()
	binPath := filepath.Join(dir, "sample.png")
	if err := os.WriteFile(binPath, payload, 0600); err != nil {
		t.Fatalf("write payload: %v", err)
	}

	url := fmt.Sprintf("http://%s/n/ns/b/bucket/o/test.png", ln2.Addr().String())
	src := fmt.Sprintf(`
string $body = file_get_contents(%q)
map $res = Http::request("PUT", %q, {
    "headers": {
        "Content-Type": "application/octet-stream",
        "Content-Length": strval(__joss_view_size($body))
    },
    "body": $body,
    "timeout": 10
})
print(intval($res["status"]))
print(strval($res["body"]))
`, filepath.ToSlash(binPath), url)

	srcPath := filepath.Join(dir, "main.joss")
	if err := os.WriteFile(srcPath, []byte(src), 0600); err != nil {
		t.Fatalf("write main.joss: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, "run", srcPath)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("joss run failed: %v\n%s", err, out)
	}

	res := <-ch
	if res.err != nil {
		t.Fatalf("server error: %v", res.err)
	}
	idx := bytes.Index(res.raw, []byte("\r\n\r\n"))
	if idx < 0 {
		t.Fatalf("missing header terminator in raw request: %q", string(res.raw))
	}
	hdrText := string(res.raw[:idx])
	body := res.raw[idx+4:]

	clCount := 0
	clVal := ""
	for _, line := range strings.Split(hdrText, "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), "content-length:") {
			clCount++
			clVal = strings.TrimSpace(line[len("content-length:"):])
		}
	}
	if clCount != 1 {
		t.Fatalf("expected exactly 1 Content-Length header, got %d\nheaders:\n%s", clCount, hdrText)
	}
	if clVal != strconv.Itoa(len(payload)) {
		t.Fatalf("Content-Length = %q, want %d", clVal, len(payload))
	}
	if !bytes.Equal(body, payload) {
		t.Fatalf("body mismatch:\n got: %x\nwant: %x", body, payload)
	}
	lines := strings.Fields(strings.TrimSpace(string(out)))
	if len(lines) < 2 || lines[0] != "200" || lines[1] != "ok" {
		t.Fatalf("unexpected stdout: %q", string(out))
	}
}

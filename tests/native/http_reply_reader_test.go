package native_test

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDifferential_HTTPGetResponseErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/short":
			w.Header().Set("Content-Length", "4")
			_, _ = io.WriteString(w, "x")
		case "/empty":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "missing")
		}
	}))
	defer server.Close()
	src := fmt.Sprintf(`
map $result = Http::request("GET", %[1]q . "/short")
print($result["status"] === 0 && $result["body"] === "" && $result["error"] === "Incomplete HTTP response body")
try {
    print(Http::get(%[1]q . "/short"))
} catch ($failure) {
    print($failure)
}
print(Http::get(%[1]q . "/empty") === "")
print(Http::get(%[1]q . "/missing"))
print(Http::get("") === "")
print(Http::post(%[1]q . "/short") === "")
`, server.URL)
	assertManagedOutput(t, []byte(src), "true\nIncomplete HTTP response body\ntrue\nmissing\ntrue\ntrue\n")
}

func TestDifferential_HTTPReplyReader(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// The first CR is the last byte in a four-byte block. The next block
	// contains LF, a binary payload and the start of the next line.
	limit := strings.Repeat("x", 65536)
	const invalid = "Invalid or incomplete HTTP line"
	const oversized = "Oversized HTTP line"
	cases := []struct {
		wire   string
		budget int
		want   string
	}{
		{limit + "\r\n", 65538, "65536"},
		{limit + "x\r\n", 65539, oversized},
		{"x\r\n", 2, oversized},
		{"\r\n", 1, oversized},
		{"\r\n", 2, "0"},
		{"a\nb", 5, invalid},
		{"a\x00b", 5, invalid},
		{"a\x7fb", 5, invalid},
		{"a", 5, invalid},
		{"a\r", 5, "Malformed HTTP line ending"},
		{"a\rx", 5, "Malformed HTTP line ending"},
	}
	frames := []string{"a\tb\r\n\x00\xffx\r\n12345678", "ABCDtail"}
	var src, want strings.Builder
	fmt.Fprintf(&src, `public func openProbe(): Socket {
    mixed $fd = __joss_tcp_connect("127.0.0.1", %d)
    Socket $socket = $fd
    return $socket
}
public func checkLine(int $budget): void {
    Socket $probe = openProbe()
    var $reader = new JossTCPBufferedReader($probe, 4096)
    try {
        string $line = __joss_http_reply_line($reader, $budget)
        print(__joss_view_size($line))
    } catch ($err) {
        print($err)
    }
    __joss_tcp_close($probe)
}
Socket $fd = openProbe()
var $reader = new JossTCPBufferedReader($fd, 4)
print(__joss_http_reply_line($reader, 5) === "a\tb")
print($reader->readStringExact(-1) === null)
print($reader->readStringExact(0) === "")
string $data = strval($reader->readStringExact(2))
print(__joss_view_size($data) == 2 && __joss_view_byte($data, 0) == 0 && __joss_view_byte($data, 1) == 255)
print(__joss_http_reply_line($reader, 3) === "x")
print($reader->readStringExact(7) === "1234567")
print($reader->readStringExact(8388608) === null)
__joss_tcp_close($fd)
Socket $next = openProbe()
var $blocks = new JossTCPBufferedReader($next, 4)
string $first = strval($blocks->readStringExact(4))
print($blocks->readStringExact(4) === "tail" && $first === "ABCD")
__joss_tcp_close($next)
`, ln.Addr().(*net.TCPAddr).Port)
	want.WriteString(strings.Repeat("true\n", 8))
	for _, tc := range cases {
		frames = append(frames, tc.wire)
		fmt.Fprintf(&src, "checkLine(%d)\n", tc.budget)
		want.WriteString(tc.want + "\n")
	}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 2; i++ {
			for _, frame := range frames {
				conn, err := ln.Accept()
				if err != nil {
					done <- err
					return
				}
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				_, err = io.WriteString(conn, frame)
				_ = conn.Close()
				if err != nil {
					done <- err
					return
				}
			}
		}
		done <- nil
	}()
	assertManagedOutput(t, []byte(src.String()), want.String())
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

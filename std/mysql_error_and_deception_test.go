package std_test

import (
	"os"
	"strings"
	"testing"
)

func TestMySQLPreparedErrorIncludesMessageText(t *testing.T) {
	raw, err := os.ReadFile("database/mysql_native.joss")
	if err != nil {
		t.Fatalf("read database/mysql_native.joss: %v", err)
	}
	src := string(raw)
	for _, want := range []string{
		"func __joss_mysql_prepared_error(",
		"int $msgOffset = 3",
		"$msgOffset = 9",
		"__joss_mysql_bytes_slice_str($packet->data, $msgOffset, $packet->len() - $msgOffset)",
		`$error = $error . ": " . $msg`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("database/mysql_native.joss missing full ERR_Packet message extraction: %q", want)
		}
	}
}

func TestSecurityDeceptionMasks500WhenNotDebug(t *testing.T) {
	raw, err := os.ReadFile("http/server.joss")
	if err != nil {
		t.Fatalf("read http/server.joss: %v", err)
	}
	src := string(raw)
	for _, want := range []string{
		`print("[Server Error 500] " . $_method . " " . $path . ": " . $dispatchErr)`,
		"($deceptionEnabled && !$isDebug) ? {",
		`Ocultando error 500 como 404 Not Found`,
		`str_starts_with($respStr, "HTTP/1.1 500")`,
		`str_starts_with($respStr, "HTTP/1.0 500")`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("http/server.joss missing Security Deception 500 masking: %q", want)
		}
	}
}

func TestRequestAllExcludesInternalMetadataFields(t *testing.T) {
	raw, err := os.ReadFile("http/request.joss")
	if err != nil {
		t.Fatalf("read http/request.joss: %v", err)
	}
	src := string(raw)
	for _, key := range []string{
		`"_headers"`, `"_host"`, `"_scheme"`, `"_files"`,
		`"_cookies"`, `"_method"`, `"_referer"`, `"_token"`,
		`"_body"`, `"_path"`, `"_query"`, `"_uri"`,
		`"_ip"`, `"_error"`, `"_tmp_uploads"`,
	} {
		if !strings.Contains(src, `$key == `+key) {
			t.Errorf("http/request.joss __joss_host_Request_isInternalField missing %s", key)
		}
	}
}

func TestMySQLConnectDoesNotPauseArenaForRequestScope(t *testing.T) {
	raw, err := os.ReadFile("database/mysql_native.joss")
	if err != nil {
		t.Fatalf("read database/mysql_native.joss: %v", err)
	}
	src := string(raw)
	for _, want := range []string{
		"($dbScope == null) ? {",
		"$previousArena = joss_req_arena_pause()",
		"joss_req_arena_resume($previousArena)",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("database/mysql_native.joss missing $dbScope == null arena guard: %q", want)
		}
	}
}

package std_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMemoryOriginDiagnosticsContract(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("mem", "diagnostics.joss"))
	if err != nil {
		t.Fatalf("read std/mem/diagnostics.joss: %v", err)
	}
	src := string(data)

	requiredFields := []string{
		"$prevJossHeapBytes",
		"$prevExternalBytes",
		"$lastOrigin",
		"$lastHint",
		"$lastRoute",
	}
	for _, field := range requiredFields {
		if !strings.Contains(src, field) {
			t.Errorf("std/mem/diagnostics.joss missing static field %q", field)
		}
	}

	requiredFunctions := []string{
		"public static func classifyOrigin(",
		"public static func originHint(",
	}
	for _, fn := range requiredFunctions {
		if !strings.Contains(src, fn) {
			t.Errorf("std/mem/diagnostics.joss missing function %q", fn)
		}
	}

	requiredOrigins := []string{
		`"joss_fragmentation"`,
		`"gc_starved_under_load"`,
		`"external_c_ffi_or_glibc"`,
		`"joss_heap_growth"`,
		`"stable"`,
	}
	for _, origin := range requiredOrigins {
		if !strings.Contains(src, origin) {
			t.Errorf("std/mem/diagnostics.joss missing origin classification %s", origin)
		}
	}

	requiredHints := []string{
		"[ORIGEN: LIBRERÍA EXTERNA / FFI / GLIBC]",
		"std/net/socket_tls_pure.joss",
		"std/database/sqlite_pure_engine.joss",
		"[ORIGEN: LENGUAJE / HEAP JOSS]",
		"[ORIGEN: LENGUAJE / FRAGMENTACIÓN]",
		"[ORIGEN: LENGUAJE / GC POSPUESTO]",
		"delta_joss:",
		"delta_externo:",
	}
	for _, hint := range requiredHints {
		if !strings.Contains(src, hint) {
			t.Errorf("std/mem/diagnostics.joss missing hint fragment %q", hint)
		}
	}
}

func TestMemoryOriginServerTelemetryContract(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("http", "server.joss"))
	if err != nil {
		t.Fatalf("read std/http/server.joss: %v", err)
	}
	src := string(data)

	for _, field := range []string{"lastRoute", "lastHint"} {
		if strings.Contains(src, "JossMemDiagnostics::$"+field+" =") {
			t.Errorf("HTTP workers must not publish request data in process-wide %s", field)
		}
	}
	requiredTelemetry := []string{
		"JossMemDiagnostics::classifyOrigin(",
		"JossMemDiagnostics::originHint(",
		"memory_origin",
		"memory_hint",
		"joss_heap_kb",
		"joss_live_kb",
		"external_ffi_kb",
	}
	for _, marker := range requiredTelemetry {
		if !strings.Contains(src, marker) {
			t.Errorf("std/http/server.joss missing telemetry marker %q", marker)
		}
	}

	cpuData, err := os.ReadFile(filepath.Join("system", "cpu.joss"))
	if err != nil {
		t.Fatalf("read std/system/cpu.joss: %v", err)
	}
	cpuSrc := string(cpuData)
	for _, marker := range requiredTelemetry {
		if !strings.Contains(cpuSrc, marker) {
			t.Errorf("std/system/cpu.joss anomalyJSON missing telemetry marker %q", marker)
		}
	}
}

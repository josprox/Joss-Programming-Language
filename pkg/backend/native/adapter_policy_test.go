package native

import (
	"strings"
	"testing"

	"github.com/jossecurity/joss/pkg/ir"
	"github.com/jossecurity/joss/pkg/jit"
)

func TestUnimplementedFrameworkSymbolPolicyIsNarrow(t *testing.T) {
	for _, label := range []string{
		"fn_Router_get",
		"fn_Schema_foreign",
		"fn_Plugin_register",
		"fn_GranDB_table",
		"fn_HttpServer_start",
	} {
		if !isUnimplementedFrameworkTarget(label) {
			t.Errorf("expected framework placeholder target %q to be identified", label)
		}
	}
	for _, label := range []string{
		"fn_strpos",
		"fn_Auth_check",
		"fn_Session_get",
		"fn___joss_db_query",
		"fn_User_find",
	} {
		if isUnimplementedFrameworkTarget(label) {
			t.Errorf("runtime or application symbol %q must not be classified as a framework placeholder", label)
		}
	}
}

func TestRawPointerCastsCompileOnBothMachineBackends(t *testing.T) {
	for _, target := range []Target{
		{OS: "linux", Arch: "amd64"},
		{OS: "linux", Arch: "arm64"},
	} {
		t.Run(target.DashString(), func(t *testing.T) {
			program := ir.NewProgram("raw_pointer_cast")
			main := ir.NewFunction("main", ir.TypeI64)
			ptr := main.NewTemp(ir.PtrType(ir.TypeI64), "ptr")
			main.EntryBlock.AddInstruction(&ir.CastInst{Dest: ptr, Val: ir.NewConstInt(4096, ir.TypeI64), TargetType: ir.PtrType(ir.TypeI64)})
			addr := main.NewTemp(ir.TypeI64, "addr")
			main.EntryBlock.AddInstruction(&ir.CastInst{Dest: addr, Val: ptr, TargetType: ir.TypeI64})
			mixedPtr := main.NewTemp(ir.PtrType(ir.TypeI64), "mixed_ptr")
			main.EntryBlock.AddInstruction(&ir.CastInst{Dest: mixedPtr, Val: ir.NewConstInt(8192, ir.TypeMixed), TargetType: ir.PtrType(ir.TypeI64)})
			mixed := main.NewTemp(ir.TypeMixed, "mixed")
			main.EntryBlock.AddInstruction(&ir.CastInst{Dest: mixed, Val: mixedPtr, TargetType: ir.TypeMixed})
			main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: addr})
			program.AddFunction(main)

			if _, _, err := SelectCodeEmitter(target, false).Compile(program); err != nil {
				t.Fatalf("raw pointer casts must compile on %s: %v", target.DashString(), err)
			}
		})
	}
}

func TestAOTRejectsMissingFrameworkMethodInsteadOfEmittingPlaceholder(t *testing.T) {
	program := ir.NewProgram("missing_framework_method")
	main := ir.NewFunction("main", ir.TypeI64)
	main.EntryBlock.AddInstruction(&ir.CallInst{Callee: "Router_get"})
	main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
	program.AddFunction(main)

	for _, target := range []Target{
		{OS: "linux", Arch: "amd64"},
		{OS: "linux", Arch: "arm64"},
	} {
		emitter := SelectCodeEmitter(target, false)
		if _, _, err := emitter.Compile(program); err == nil || !strings.Contains(err.Error(), "JOSS-NATIVE-001") || !strings.Contains(err.Error(), "Router_get") {
			t.Errorf("missing framework implementation must fail with JOSS-NATIVE-001 on %s, got %v", target, err)
		}
	}
}

func TestAOTRejectsUnimplementedHostServiceInsteadOfEmittingNoop(t *testing.T) {
	program := ir.NewProgram("unsupported_host_service")
	main := ir.NewFunction("main", ir.TypeI64)
	main.EntryBlock.AddInstruction(&ir.CallHostServiceInst{ClassName: "TestService", MethodName: "ping"})
	main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
	program.AddFunction(main)

	emitter := SelectCodeEmitter(Target{OS: "linux", Arch: "amd64"}, false)
	_, _, err := emitter.Compile(program)
	if err == nil || !strings.Contains(err.Error(), "TestService::ping") {
		t.Fatalf("AOT compile should reject unimplemented TestService::ping, got %v", err)
	}
}

func TestAOTDoesNotEmitHostBridgeStub(t *testing.T) {
	program := ir.NewProgram("standalone_without_host_bridge")
	main := ir.NewFunction("main", ir.TypeI64)
	main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
	program.AddFunction(main)

	emitter := SelectCodeEmitter(Target{OS: "linux", Arch: "amd64"}, false)
	if _, listing, err := emitter.Compile(program); err != nil {
		t.Fatalf("compile failed: %v", err)
	} else if strings.Contains(listing, "_joss_host_bridge") {
		t.Fatal("standalone AOT output must not contain a no-op host bridge symbol")
	}
}

func TestNativeEmittersRejectUnverifiedIR(t *testing.T) {
	program := ir.NewProgram("invalid_without_terminator")
	program.AddFunction(ir.NewFunction("main", ir.TypeI64))

	for _, target := range []Target{{OS: "linux", Arch: "amd64"}, {OS: "linux", Arch: "arm64"}} {
		t.Run(target.DashString(), func(t *testing.T) {
			_, _, err := SelectCodeEmitter(target, false).Compile(program)
			if err == nil || !strings.Contains(err.Error(), "IR no verificado") {
				t.Fatalf("native emitter must reject invalid IR before code generation, got %v", err)
			}
		})
	}
}

func TestNativeEmittersReportUnsupportedRuntimeCapabilities(t *testing.T) {
	targets := []Target{
		{OS: "linux", Arch: "amd64"}, {OS: "linux", Arch: "arm64"},
		{OS: "windows", Arch: "amd64"}, {OS: "windows", Arch: "arm64"},
		{OS: "darwin", Arch: "amd64"}, {OS: "darwin", Arch: "arm64"},
		{OS: "android", Arch: "arm64"},
	}
	for _, target := range targets {
		t.Run(target.DashString()+"/json_decode", func(t *testing.T) {
			program := ir.NewProgram("unsupported_json_decode")
			main := ir.NewFunction("main", ir.TypeI64)
			result := main.NewTemp(ir.TypeI64, "decoded")
			main.EntryBlock.AddInstruction(&ir.CallBuiltinInst{
				Dest:      result,
				BuiltinID: "json_decode",
				Args:      []ir.Value{ir.NewConstString(`{"ok":true}`)},
			})
			main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
			program.AddFunction(main)

			_, _, err := SelectCodeEmitter(target, false).Compile(program)
			if err == nil || !strings.Contains(err.Error(), "JOSS-NATIVE-001") || !strings.Contains(err.Error(), "json_decode") {
				t.Fatalf("native backend must report the json_decode gap explicitly, got %v", err)
			}
		})

		for _, runtimeCall := range []string{"__joss_db_is_connected", "__joss_db_query", "__joss_db_execute"} {
			t.Run(target.DashString()+"/"+runtimeCall, func(t *testing.T) {
				program := ir.NewProgram("unsupported_database_runtime")
				main := ir.NewFunction("main", ir.TypeI64)
				main.EntryBlock.AddInstruction(&ir.CallRuntimeInst{Func: runtimeCall})
				main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
				program.AddFunction(main)

				_, _, err := SelectCodeEmitter(target, false).Compile(program)
				if err == nil || !strings.Contains(err.Error(), "JOSS-NATIVE-001") || !strings.Contains(err.Error(), runtimeCall) {
					t.Fatalf("native backend must report standalone database gap %s explicitly, got %v", runtimeCall, err)
				}
			})
		}

		t.Run(target.DashString()+"/session", func(t *testing.T) {
			program := ir.NewProgram("unsupported_session_state")
			main := ir.NewFunction("main", ir.TypeI64)
			main.EntryBlock.AddInstruction(&ir.CallHostServiceInst{ClassName: "Session", MethodName: "get", Args: []ir.Value{ir.NewConstString("user_id")}})
			main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
			program.AddFunction(main)

			_, _, err := SelectCodeEmitter(target, false).Compile(program)
			if err == nil || !strings.Contains(err.Error(), "JOSS-NATIVE-001") || !strings.Contains(err.Error(), "Session::get") {
				t.Fatalf("native backend must report missing session state explicitly, got %v", err)
			}
		})
	}
}

func TestJITJSONDecodeBridgeIsAvailableWhenTheHostSupportsCallbacks(t *testing.T) {
	if !jit.SupportsInProcessHostBridge() {
		t.Skip("host callback bridge is only available on supported hosts")
	}

	program := ir.NewProgram("jit_json_decode")
	jossJSONDecode := ir.NewFunction("__joss_host_JSON_decode", ir.TypeI64)
	jossJSONDecode.Params = append(jossJSONDecode.Params, &ir.ParamValue{Index: 0, Name: "source", ValueType: ir.TypeString})
	jossJSONDecode.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
	program.AddFunction(jossJSONDecode)

	main := ir.NewFunction("main", ir.TypeI64)
	decoded := main.NewTemp(ir.TypeI64, "decoded")
	main.EntryBlock.AddInstruction(&ir.CallBuiltinInst{
		Dest:      decoded,
		BuiltinID: "json_decode",
		Args:      []ir.Value{ir.NewConstString(`{"ok":true}`)},
	})
	main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
	program.AddFunction(main)

	emitter := SelectCodeEmitter(HostTarget(), false)
	executable, err := emitter.CompileInMemory(program)
	if err != nil {
		t.Fatalf("JIT should compile json_decode with pure-Joss __joss_host_JSON_decode: %v", err)
	}
	defer executable.Free()
	if exitCode, err := executable.Execute(); err != nil || exitCode != 0 {
		t.Fatalf("JIT json_decode execution = (%d, %v), want (0, nil)", exitCode, err)
	}
}

func TestProductServiceCallsRequireAndPreferJossImplementations(t *testing.T) {
	for _, target := range []Target{{OS: "windows", Arch: "amd64"}, {OS: "linux", Arch: "arm64"}} {
		t.Run(target.DashString()+"/missing", func(t *testing.T) {
			program := ir.NewProgram("missing_auth_owner")
			main := ir.NewFunction("main", ir.TypeI64)
			main.EntryBlock.AddInstruction(&ir.CallHostServiceInst{ClassName: "Auth", MethodName: "check"})
			main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
			program.AddFunction(main)

			_, _, err := SelectCodeEmitter(target, false).Compile(program)
			if err == nil || !strings.Contains(err.Error(), "JOSS-NATIVE-001") || !strings.Contains(err.Error(), "Auth_check") {
				t.Fatalf("missing Joss Auth implementation must fail explicitly, got %v", err)
			}
		})

		t.Run(target.DashString()+"/joss_owner", func(t *testing.T) {
			program := ir.NewProgram("joss_auth_owner")
			authCheck := ir.NewFunction("Auth_check", ir.TypeBool)
			authCheck.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstBool(true)})
			program.AddFunction(authCheck)
			main := ir.NewFunction("main", ir.TypeI64)
			result := main.NewTemp(ir.TypeBool, "check")
			main.EntryBlock.AddInstruction(&ir.CallHostServiceInst{Dest: result, ClassName: "Auth", MethodName: "check"})
			main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
			program.AddFunction(main)

			_, listing, err := SelectCodeEmitter(target, false).Compile(program)
			if err != nil {
				t.Fatalf("Joss-owned Auth implementation should compile: %v", err)
			}
			if count := strings.Count(listing, "fn_Auth_check:"); count != 1 {
				t.Fatalf("Joss Auth implementation was shadowed by a native placeholder: label count=%d", count)
			}
		})
	}
}

func TestSessionCapabilityFailureMatchesJITAndAOT(t *testing.T) {
	program := ir.NewProgram("session_capability_parity")
	main := ir.NewFunction("main", ir.TypeI64)
	main.EntryBlock.AddInstruction(&ir.CallHostServiceInst{
		ClassName:  "Session",
		MethodName: "get",
		Args:       []ir.Value{ir.NewConstString("user_id")},
	})
	main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
	program.AddFunction(main)

	emitter := SelectCodeEmitter(HostTarget(), false)
	_, _, aotErr := emitter.Compile(program)
	if aotErr == nil {
		t.Fatal("AOT unexpectedly compiled Session::get without request-scoped session state")
	}
	_, jitErr := emitter.CompileInMemory(program)
	if jitErr == nil {
		t.Fatal("JIT unexpectedly compiled Session::get without request-scoped session state")
	}
	for mode, err := range map[string]error{"AOT": aotErr, "JIT": jitErr} {
		if !strings.Contains(err.Error(), "JOSS-NATIVE-001") || !strings.Contains(err.Error(), "Session::get") {
			t.Errorf("%s capability diagnostic = %v, want JOSS-NATIVE-001 for Session::get", mode, err)
		}
	}
}

func TestNativeSocketHostServicesMatchEmittedTargetABIs(t *testing.T) {
	cases := []struct {
		target Target
		want   bool
	}{
		{target: Target{OS: "windows", Arch: "amd64"}, want: true},
		{target: Target{OS: "linux", Arch: "amd64"}, want: true},
		{target: Target{OS: "linux", Arch: "arm64"}, want: true},
		{target: Target{OS: "darwin", Arch: "arm64"}, want: true},
		{target: Target{OS: "darwin", Arch: "amd64"}, want: true},
		{target: Target{OS: "windows", Arch: "arm64"}, want: true},
	}
	for _, tc := range cases {
		if isSupportedHostService(tc.target, "Socket", "receive") {
			t.Errorf("Socket.receive without its Joss owner on %s", tc.target)
		}
		if isSupportedHostService(tc.target, "Socket", "send") {
			t.Errorf("Socket.send without its Joss owner on %s", tc.target)
		}
		for _, method := range []string{"listen", "accept", "close"} {
			if got := isSupportedHostService(tc.target, "Socket", method); got != tc.want {
				t.Errorf("Socket::%s support for %s = %v, want %v", method, tc.target, got, tc.want)
			}
		}
	}
	if isSupportedHostService(Target{OS: "linux", Arch: "amd64"}, "Socket", "bind") {
		t.Fatal("unemitted Socket::bind must not be reported as supported")
	}
	for _, target := range []Target{
		{OS: "windows", Arch: "amd64"}, {OS: "linux", Arch: "amd64"}, {OS: "darwin", Arch: "amd64"},
		{OS: "windows", Arch: "arm64"}, {OS: "linux", Arch: "arm64"}, {OS: "darwin", Arch: "arm64"}, {OS: "android", Arch: "arm64"},
	} {
		if !isSupportedHostService(target, "Socket", "tcp") {
			t.Errorf("%s outbound Socket::tcp must be available through getaddrinfo/connect", target)
		}
	}
}

func TestNativeRequestInputRequiresJossOwner(t *testing.T) {
	for _, target := range []Target{
		{OS: "windows", Arch: "amd64"},
		{OS: "linux", Arch: "amd64"},
		{OS: "darwin", Arch: "amd64"},
		{OS: "windows", Arch: "arm64"},
		{OS: "linux", Arch: "arm64"},
		{OS: "darwin", Arch: "arm64"},
		{OS: "android", Arch: "arm64"},
	} {
		for _, method := range []string{"input", "all", "post"} {
			if isSupportedHostService(target, "Request", method) {
				t.Errorf("Request::%s must resolve to its Joss owner on %s", method, target)
			}
		}
	}
}

func TestSelectCodeEmitterRejectsUnsupportedArchitecture(t *testing.T) {
	program := ir.NewProgram("unsupported_arm32")
	main := ir.NewFunction("main", ir.TypeI64)
	main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
	program.AddFunction(main)

	for _, target := range []Target{{OS: "linux", Arch: "arm"}, {OS: "plan9", Arch: "amd64"}} {
		_, _, err := SelectCodeEmitter(target, false).Compile(program)
		if err == nil || !strings.Contains(err.Error(), "target no soportado") || !strings.Contains(err.Error(), target.String()) {
			t.Errorf("unsupported target must fail instead of falling through to an emitter, got %v", err)
		}
	}

	for _, target := range []Target{{OS: "linux", Arch: "x86_64"}, {OS: "linux", Arch: "aarch64"}} {
		if _, _, err := SelectCodeEmitter(target, false).Compile(program); err != nil {
			t.Errorf("architecture alias %s should select its canonical emitter: %v", target, err)
		}
	}
}

func TestWindowsARM64AOTRejectsPOSIXOnlyBuiltins(t *testing.T) {
	for _, builtin := range []string{"__joss_syscall"} {
		program := ir.NewProgram("windows_arm64_" + builtin)
		main := ir.NewFunction("main", ir.TypeI64)
		main.EntryBlock.AddInstruction(&ir.CallBuiltinInst{BuiltinID: builtin})
		main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
		program.AddFunction(main)

		err := ValidateAOTCapabilities(program, Target{OS: "windows", Arch: "arm64"})
		if err == nil || !strings.Contains(err.Error(), "JOSS-NATIVE-001") || !strings.Contains(err.Error(), builtin) {
			t.Fatalf("Windows ARM64 %s must fail before emission, got %v", builtin, err)
		}
	}
}

func TestAArch64RejectsUnimplementedHostService(t *testing.T) {
	program := ir.NewProgram("unsupported_host_service_arm64")
	main := ir.NewFunction("main", ir.TypeI64)
	main.EntryBlock.AddInstruction(&ir.CallHostServiceInst{ClassName: "TestService", MethodName: "ping"})
	main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
	program.AddFunction(main)

	emitter := SelectCodeEmitter(Target{OS: "linux", Arch: "arm64"}, false)
	_, _, err := emitter.Compile(program)
	if err == nil || !strings.Contains(err.Error(), "TestService::ping") {
		t.Fatalf("AArch64 AOT compile should reject unimplemented TestService::ping, got %v", err)
	}
}

func TestArrayKeyExistsBuiltinEmitsForAMD64AndARM64(t *testing.T) {
	program := ir.NewProgram("array_key_exists")
	main := ir.NewFunction("main", ir.TypeI64)
	result := main.NewTemp(ir.TypeBool, "exists")
	main.EntryBlock.AddInstruction(&ir.CallBuiltinInst{
		Dest:      result,
		BuiltinID: "array_key_exists",
		Args: []ir.Value{
			ir.NewConstString("present"),
			ir.NewConstNull(ir.PtrType(ir.TypeI64)),
		},
	})
	main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: ir.NewConstInt(0, ir.TypeI64)})
	program.AddFunction(main)
	if err := ir.NewVerifier().Verify(program); err != nil {
		t.Fatalf("test IR is invalid: %v", err)
	}

	for _, target := range []Target{{OS: "windows", Arch: "amd64"}, {OS: "linux", Arch: "arm64"}} {
		t.Run(target.DashString(), func(t *testing.T) {
			emitter := SelectCodeEmitter(target, false)
			binary, _, err := emitter.Compile(program)
			if err != nil {
				t.Fatalf("array_key_exists emission failed for %s: %v", target, err)
			}
			if len(binary) == 0 {
				t.Fatalf("array_key_exists emitted an empty binary for %s", target)
			}
		})
	}
}

func TestValueKindBuiltinEmitsForAMD64AndARM64(t *testing.T) {
	program := ir.NewProgram("strict_value_kind")
	main := ir.NewFunction("main", ir.TypeI64)
	kind := main.NewTemp(ir.TypeI64, "kind")
	main.EntryBlock.AddInstruction(&ir.CallBuiltinInst{
		Dest:      kind,
		BuiltinID: "__joss_value_kind",
		Args:      []ir.Value{ir.NewConstBool(false)},
	})
	main.EntryBlock.SetTerminator(&ir.ReturnTerminator{Val: kind})
	program.AddFunction(main)
	if err := ir.NewVerifier().Verify(program); err != nil {
		t.Fatalf("test IR is invalid: %v", err)
	}

	for _, target := range []Target{{OS: "windows", Arch: "amd64"}, {OS: "linux", Arch: "arm64"}} {
		t.Run(target.DashString(), func(t *testing.T) {
			binary, _, err := SelectCodeEmitter(target, false).Compile(program)
			if err != nil {
				t.Fatalf("__joss_value_kind emission failed for %s: %v", target, err)
			}
			if len(binary) == 0 {
				t.Fatalf("__joss_value_kind emitted an empty binary for %s", target)
			}
		})
	}
}

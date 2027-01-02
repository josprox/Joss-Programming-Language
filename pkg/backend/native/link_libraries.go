package native

import (
	"fmt"

	"github.com/jossecurity/joss/pkg/ir"
)

type callSource uint8

const (
	directCall callSource = iota
	externCall
	indirectCall
)

func visitFunctionCalls(fn *ir.Function, visit func(string, callSource) bool) bool {
	if fn == nil {
		return false
	}
	var scan func([]*ir.BasicBlock) bool
	scan = func(blocks []*ir.BasicBlock) bool {
		for _, block := range blocks {
			for _, inst := range block.Instructions {
				var name string
				source := directCall
				switch v := inst.(type) {
				case *ir.CallInst:
					name = v.Callee
				case *ir.CallBuiltinInst:
					name = v.BuiltinID
				case *ir.CallRuntimeInst:
					name = v.Func
				case *ir.CallHostServiceInst:
					name = v.ClassName + "_" + v.MethodName
				case *ir.ExternCallInst:
					name = v.Symbol
					source = externCall
				case *ir.CallIndirectInst:
					name = "joss_closure_prepare_call"
					source = indirectCall
				case *ir.TryCatchInst:
					if scan(v.TryBlocks) || scan(v.CatchBlocks) {
						return true
					}
					continue
				default:
					continue
				}
				if name != "" && visit(name, source) {
					return true
				}
			}
		}
		return false
	}
	return scan(fn.Blocks)
}

func visitImageCalls(program *ir.Program, visit func(string, callSource) bool) bool {
	if program == nil {
		return false
	}
	for _, fn := range program.Functions {
		if visitFunctionCalls(fn, visit) {
			return true
		}
	}
	return false
}

func recordCall(calls, targets map[string]bool, name string, source callSource) {
	if source != indirectCall {
		calls[name] = true
		calls["fn_"+name] = true
	}
	if targets != nil && source != externCall {
		targets[name] = true
		targets["fn_"+name] = true
		targets["joss_"+name] = true
	}
}

// Index once when checking a whole library against the same immutable IR.
func indexImageCalls(prog *ir.Program) (calls, targets map[string]bool) {
	calls = make(map[string]bool)
	targets = make(map[string]bool)
	visitImageCalls(prog, func(name string, source callSource) bool {
		recordCall(calls, targets, name, source)
		return false
	})
	return calls, targets
}

// Standalone capability checks do not own an image and can stop at first use.
func programUsesAny(program *ir.Program, names ...string) bool {
	if program == nil || len(names) == 0 {
		return false
	}
	want := make(map[string]bool, len(names))
	for _, name := range names {
		want[name] = true
	}
	return visitImageCalls(program, func(name string, source callSource) bool {
		return source != indirectCall && (want[name] || want["fn_"+name])
	})
}

// Include conversions introduced by native lowering, even inside try/catch.
func numericTextUses(prog *ir.Program) (integer, floating bool) {
	dynamic := func(v ir.Value) bool { return v.Type().Kind == ir.TypeKindMixed || v.Type().Kind == ir.TypeKindUnknown }
	call := func(name string, args []ir.Value) {
		if len(args) == 0 {
			return
		}
		switch name {
		case "intval":
			kind := args[0].Type()
			integer = integer || (!kind.IsInteger() && kind.Kind != ir.TypeKindBool && kind.Kind != ir.TypeKindF64)
		case "floatval", "doubleval":
			floating = floating || args[0].Type().Kind == ir.TypeKindString
		}
	}
	var scan func([]*ir.BasicBlock)
	scan = func(blocks []*ir.BasicBlock) {
		for _, block := range blocks {
			for _, inst := range block.Instructions {
				switch v := inst.(type) {
				case *ir.CallInst:
					call(v.Callee, v.Args)
				case *ir.CallBuiltinInst:
					call(v.BuiltinID, v.Args)
				case *ir.BinaryInst:
					integer = integer || dynamic(v.Left) || dynamic(v.Right)
				case *ir.CompareInst:
					switch v.Op {
					case ir.OpCmpLt, ir.OpCmpLe, ir.OpCmpGt, ir.OpCmpGe, ir.OpCmpULt, ir.OpCmpUGe, ir.OpSpaceship:
						integer = integer || dynamic(v.Left) || dynamic(v.Right)
					}
				case *ir.TryCatchInst:
					scan(v.TryBlocks)
					scan(v.CatchBlocks)
				}
			}
		}
	}
	for _, fn := range prog.Functions {
		scan(fn.Blocks)
	}
	return
}

type callIndex map[string]bool

func (c callIndex) usesAny(names ...string) bool {
	for _, name := range names {
		if c[name] {
			return true
		}
	}
	return false
}

func linkImageLibraries(prog *ir.Program, target Target, seedTables ...map[string][]map[string]string) (*ir.Program, error) {
	rawCalls, _ := indexImageCalls(prog)
	calls := callIndex(rawCalls)
	seenFuncs := make(map[string]*ir.Function, len(prog.Functions))
	for name, fn := range prog.Functions {
		seenFuncs[name] = fn
	}
	reindexIfChanged := func(next *ir.Program) {
		if next == nil {
			return
		}
		if next == prog && len(next.Functions) == len(seenFuncs) {
			return
		}
		canIncremental := len(next.Functions) >= len(seenFuncs)
		if canIncremental {
			for name, oldFn := range seenFuncs {
				curFn, exists := next.Functions[name]
				if !exists || curFn != oldFn {
					canIncremental = false
					break
				}
			}
		}
		prog = next
		if !canIncremental {
			nextCalls, _ := indexImageCalls(prog)
			calls = callIndex(nextCalls)
			seenFuncs = make(map[string]*ir.Function, len(prog.Functions))
			for name, fn := range prog.Functions {
				seenFuncs[name] = fn
			}
			return
		}
		for name, fn := range prog.Functions {
			if _, ok := seenFuncs[name]; ok {
				continue
			}
			seenFuncs[name] = fn
			visitFunctionCalls(fn, func(callee string, source callSource) bool {
				recordCall(calls, nil, callee, source)
				return false
			})
		}
	}

	for _, resolverName := range []string{"__joss_get_embedded_asset", "__joss_get_embedded_asset_gz"} {
		if calls.usesAny(resolverName) {
			fn := prog.Functions[resolverName]
			if fn == nil || len(fn.Params) != 1 || !fn.Params[0].Type().Equal(ir.TypeString) || !fn.ReturnType.Equal(ir.TypeString) {
				return nil, fmt.Errorf("invalid or missing embedded asset resolver %s", resolverName)
			}
		}
	}
	if calls.usesAny("joss_memory_gc_collect_raw") {
		if err := ir.VerifyCollectorOwners(prog); err != nil {
			return nil, err
		}
		withProbe, err := ir.LinkCollectorProbe(prog, target.OS)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(withProbe)
	}
	linked, err := ir.LinkScalarMath(prog, calls.usesAny)
	if err != nil {
		return nil, err
	}
	reindexIfChanged(linked)
	if calls.usesAny("fn___joss_integer_ratio") {
		linked, err := ir.LinkIntegerRatio(prog, calls.usesAny("fn___joss_truncate_ratio"))
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if calls.usesAny("fn___joss_index_present") {
		linked, err := ir.LinkIndexPresence(prog)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if target.OS != "windows" && calls.usesAny("fn_sleep", "fn_usleep") {
		linked, err = ir.LinkPOSIXTimer(prog, target.OS, target.Arch)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if calls.usesAny("fn_async", "fn_await", "joss_native_worker_capacity") {
		linked, err = ir.LinkWorkerCapacity(prog, target.OS, target.Arch)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	registerWait := calls.usesAny("fn_cancel") && calls.usesAny("fn_async", "fn_await", "joss_channel_share_request")
	linked, err = ir.LinkFutureWait(prog, usesFutureCompletion(calls), registerWait)
	if err != nil {
		return nil, err
	}
	reindexIfChanged(linked)
	if calls.usesAny("fn___joss_future_checked") {
		linked, err = ir.LinkFutureCheck(prog)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if calls.usesAny("fn_cancel") {
		linked, err = ir.LinkFutureCancelRequest(prog, usesFutureIOCancellation(target, calls))
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if calls.usesAny("fn_async", "fn_await") {
		linked, err = ir.LinkScheduler(prog)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
		linked, err = ir.LinkWorkerContext(prog, target.OS, target.Arch)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
		if calls.usesAny("fn_sleep", "fn_usleep") {
			linked, err = ir.LinkTaskTimer(prog)
			if err != nil {
				return nil, err
			}
			reindexIfChanged(linked)
			linked, err = ir.LinkWorkerTimer(prog, target.OS, target.Arch)
			if err != nil {
				return nil, err
			}
			reindexIfChanged(linked)
		}
	}
	if calls.usesAny("__joss_future_detach", "fn___joss_future_detach", "__joss_future_report_detached", "fn___joss_future_report_detached") {
		linked, err = ir.LinkFutureDetached(prog)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	} else if calls.usesAny("__joss_future_report_aborted", "fn___joss_future_report_aborted") {
		linked, err = ir.LinkFutureAbortReport(prog)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if calls.usesAny("Socket_tcp", "fn_Socket_tcp", "Socket_tls", "fn_Socket_tls") {
		linked, err = ir.LinkDial(prog)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if calls.usesAny("Socket_listen", "fn_Socket_listen") {
		linked, err := ir.LinkListener(prog)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}

	tz := calls.usesAny("fn___joss_timezone_data", "__joss_timezone_data")
	bytes := calls.usesAny("fn___joss_file_get_bytes") || (target.OS != "windows" && tz)
	if bytes || calls.usesAny("fn_file_get_contents") {
		linked, err = ir.LinkFileReaderForTarget(prog, bytes, target.OS, target.Arch)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if !usesWindowsIOCancellation(target, calls) && calls.usesAny("joss_stream_read", "joss_stream_write", "joss_stream_seek", "joss_stream_extent", "joss_stream_sync", "joss_stream_close") {
		if target.OS == "windows" {
			linked, err = ir.LinkWindowsStreams(prog)
		} else {
			linked, err = ir.LinkPOSIXStreams(prog, target.OS, target.Arch)
		}
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if calls.usesAny("joss_file_ring_slot", "joss_file_ring_event", "joss_file_ring_setup", "joss_file_ring_enter", "joss_file_ring_register", "joss_file_ring_poll", "joss_file_ring_load32", "joss_file_ring_store32", "joss_darwin_file_aio_append", "joss_darwin_file_aio_transfer") {
		linked, err = ir.LinkInactiveFileIO(prog)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if (usesLinuxIOCancellation(target, calls) && calls.usesAny("joss_file_ring_slot")) || usesDarwinFileAIO(target, calls) {
		linked, err = ir.LinkPOSIXTaskStreams(prog, target.OS, target.Arch)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if usesFileTransferOwner(target, calls) {
		if target.OS == "windows" {
			linked, err = ir.LinkWindowsTaskStreams(prog)
			if err != nil {
				return nil, err
			}
			reindexIfChanged(linked)
		}
		linked, err = ir.LinkFileTransfer(prog, target.OS, target.Arch)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if calls.usesAny("joss_csprng_bytes") {
		linked, err = ir.LinkEntropy(prog, target.OS, target.Arch)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if target.OS != "windows" && calls.usesAny("joss_process_run") {
		linked, err = ir.LinkProcessWait(prog, target.OS, target.Arch)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
		linked, err = ir.LinkPOSIXProcessLaunch(prog, target.OS, target.Arch, usesLinkedProcessCancellation(target, calls))
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if target.OS == "windows" && calls.usesAny("__joss_win_wait_process") {
		linked, err = ir.LinkWindowsProcessWait(prog, usesWindowsIOCancellation(target, calls))
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	} else if usesProcessEvents(target, calls) {
		linked, err = ir.LinkProcessEvents(prog, target.OS, target.Arch)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if tz {
		linked, err = ir.LinkTimezoneData(prog, target.OS)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if calls.usesAny("__joss_db_get_table", "fn___joss_db_get_table", "__joss_db_set_table", "fn___joss_db_set_table") {
		var seeds map[string][]map[string]string
		if len(seedTables) > 0 {
			seeds = seedTables[0]
		}
		linked, err = ir.LinkGranDBStore(prog, seeds)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if calls.usesAny("joss_channel_event_register") {
		linked, err = ir.LinkChannelRegistration(prog)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
	}
	if calls.usesAny("joss_channel_event_new", "joss_channel_event_signal", "joss_channel_event_wait", "joss_channel_event_destroy") {
		linked, err = ir.LinkChannelEvents(prog, target.OS)
		if err != nil {
			return nil, err
		}
		reindexIfChanged(linked)
		if target.OS == "linux" || target.OS == "android" {
			linked, err = ir.LinkLinuxPipe(prog)
			if err != nil {
				return nil, err
			}
			reindexIfChanged(linked)
		} else if target.OS == "darwin" {
			linked, err = ir.LinkDarwinPipe(prog)
			if err != nil {
				return nil, err
			}
			reindexIfChanged(linked)
		}
	}
	integer, floating := numericTextUses(prog)
	prog, err = ir.LinkNumberText(prog, integer, floating)
	if err != nil {
		return nil, err
	}
	return ir.GuardStructAccesses(prog)
}

func usesFutureCompletion(calls callIndex) bool {
	return calls.usesAny("fn_async") && calls.usesAny("fn_await", "__joss_future_detach", "fn___joss_future_detach")
}

func usesCancellableTasks(calls callIndex) bool {
	return calls.usesAny("fn_async") && calls.usesAny("fn_cancel")
}

func usesLinuxIOCancellation(target Target, calls callIndex) bool {
	return (target.OS == "linux" || target.OS == "android") && usesCancellableTasks(calls)
}

func usesWindowsIOCancellation(target Target, calls callIndex) bool {
	return target.OS == "windows" && usesCancellableTasks(calls)
}

func usesDarwinIOCancellation(target Target, calls callIndex) bool {
	return target.OS == "darwin" && usesCancellableTasks(calls)
}

func usesFutureIOCancellation(target Target, calls callIndex) bool {
	return usesLinuxIOCancellation(target, calls) || usesWindowsIOCancellation(target, calls) || usesDarwinIOCancellation(target, calls)
}

func usesLinuxProcessCancellation(target Target, calls callIndex) bool {
	return usesLinuxIOCancellation(target, calls) && calls.usesAny("joss_process_run")
}

func usesDarwinProcessCancellation(target Target, calls callIndex) bool {
	return usesDarwinIOCancellation(target, calls) && calls.usesAny("joss_process_run")
}

func usesLinkedProcessCancellation(target Target, calls callIndex) bool {
	return usesLinuxProcessCancellation(target, calls) || usesDarwinProcessCancellation(target, calls)
}

func usesProcessEvents(target Target, calls callIndex) bool {
	return usesLinkedProcessCancellation(target, calls) ||
		usesWindowsIOCancellation(target, calls) && calls.usesAny("__joss_win_wait_process")
}

func usesFileTransferOwner(target Target, calls callIndex) bool {
	return usesDarwinFileAIO(target, calls) ||
		usesWindowsIOCancellation(target, calls) && calls.usesAny("joss_stream_read", "joss_stream_write")
}

func usesDarwinFileAIO(target Target, calls callIndex) bool {
	return usesDarwinIOCancellation(target, calls) && calls.usesAny("joss_darwin_file_aio_transfer")
}

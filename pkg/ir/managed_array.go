package ir

import (
	"fmt"
	"strings"
	"sync"

	"github.com/jossecurity/joss/pkg/analyzer"
)

const managedLeafSource = "<std/mem/managed_leaf.joss>"
const pagesSource = "<std/mem/pages.joss>"
const managedHeapSource = "<std/mem/managed_heap.joss>"
const channelOwnerSource = "<std/mem/channel_owner.joss>"
const futureStartSource = "<std/mem/future_start.joss>"
const schedulerEventsSource = "<std/mem/scheduler_events.joss>"
const managedObjectSource = "<std/mem/managed_object.joss>"
const managedStringSource = "<std/mem/managed_string.joss>"
const managedBoxSource = "<std/mem/box.joss>"
const managedClosureSource = "<std/mem/managed_closure.joss>"
const managedMapSource = "<std/mem/managed_map.joss>"
const managedArraySource = "<std/mem/managed_array.joss>"

// Collection instructions need the same runtime even for clients that supply
// verified IR directly. Keep its immutable declarations apart from user IR.
var managedCollectionLibrary = sync.OnceValues(func() (*analyzer.PreparedProgram, error) {
	return prepareByteLibrary("managed collections", managedArraySource, managedMapSource, managedClosureSource, managedBoxSource, managedStringSource, managedObjectSource, managedLeafSource, pagesSource, managedHeapSource, schedulerEventsSource, channelOwnerSource, futureStartSource)
})

// EmitHeapWords resolves late byte-view calls in direct IR images. Full
// programs may already own either function through file or number support.
func EmitHeapWords(prog *Program, referenced func(...string) bool, emit func(*Function) error) error {
	const source = "<std/mem/byte_view.joss>"
	for _, entry := range []runtimeEntry{
		{"__joss_mem_read_word", source, TypeI64, []Type{TypeI64}},
		{"__joss_mem_write_word", source, TypeVoid, []Type{TypeI64, TypeI64}},
	} {
		if !referenced(entry.name) {
			continue
		}
		linked, err := linkRuntimeGroup(prog, managedCollectionLibrary, entry)
		if err != nil {
			return err
		}
		if linked != prog {
			if err := emit(linked.Functions[entry.name]); err != nil {
				return err
			}
		}
	}
	return nil
}

// EmitManagedCollections validates every reserved name and ABI before publishing
// any labels. Each compilation owns the lowered functions it emits.
func EmitManagedCollections(prog *Program, referenced func(...string) bool, label func(string), emit func(*Function) error) error {
	return EmitManagedRuntime(prog, referenced, label, emit, nil)
}

// EmitManagedRuntime keeps publication state across late runtime linkage.
// Panic reporting, for example, needs string length even if the user IR
// never touches a string. Resolve its dependencies without emitting twice.
func EmitManagedRuntime(prog *Program, referenced func(...string) bool, label func(string), emit func(*Function) error, late func() error) error {
	prepared, err := managedCollectionLibrary()
	if err != nil {
		return err
	}
	graph := analyzer.NewReachabilityGraph("")
	graph.LiveFiles[managedArraySource] = true
	graph.LiveFiles[managedMapSource] = true
	graph.LiveFiles[managedClosureSource] = true
	graph.LiveFiles[managedBoxSource] = true
	graph.LiveFiles[managedStringSource] = true
	graph.LiveFiles[managedObjectSource] = true
	graph.LiveFiles[managedLeafSource] = true
	graph.LiveFiles[managedHeapSource] = true
	graph.LiveFiles[pagesSource] = true
	graph.LiveFiles[schedulerEventsSource] = true
	graph.LiveFiles[channelOwnerSource] = true
	graph.LiveFiles[futureStartSource] = true
	entries := []struct {
		name    string
		aliases []string
		args    int
		result  Type
	}{
		{"__joss_managed_heap_sweep", nil, 2, TypeI64},
		{"__joss_managed_heap_release", nil, 1, TypeI64},
		{"__joss_managed_heap_link", nil, 4, TypeVoid},
		{"__joss_managed_request_take", nil, 2, TypeI64},
		{"__joss_managed_heap_promote", nil, 3, TypeVoid},
		{"__joss_managed_heap_allocate", nil, 4, TypeI64},
		{"__joss_request_publish", nil, 1, TypeVoid},
		{"__joss_future_start", nil, 3, TypeI64},
		{"__joss_future_cancelled", nil, 0, TypeVoid},
		{"__joss_channel_share", nil, 4, TypeBool},
		{"__joss_channel_validate", []string{"joss_channel_is_valid"}, 1, TypeBool},
		{"__joss_iterator_tag", nil, 2, TypeBool},
		{"__joss_generator_validate", []string{"joss_generator_is_valid"}, 1, TypeBool},
		{"__joss_sched_event_pool", nil, 2, TypeI64},
		{"__joss_managed_arena_sync", nil, 2, TypeI64},
		{"__joss_managed_arena_switch", nil, 3, TypeVoid},
		{"__joss_managed_arena_used", nil, 3, TypeI64},
		{"__joss_managed_arena_begin", nil, 4, TypeI64},
		{"__joss_managed_arena_pause", nil, 3, TypeI64},
		{"__joss_managed_arena_resume", nil, 4, TypeVoid},
		{"__joss_managed_arena_scope_begin", nil, 4, TypeI64},
		{"__joss_managed_arena_detach", nil, 4, TypeVoid},
		{"__joss_managed_arena_finish", nil, 2, TypeI64},
		{"__joss_managed_arena_scope_end", nil, 4, TypeVoid},
		{"__joss_managed_arena_scope_destroy", nil, 4, TypeVoid},
		{"__joss_managed_arena_reset", nil, 2, TypeVoid},
		{"__joss_managed_arena_allocate", nil, 4, TypeI64},
		{"__joss_managed_leaf_bytes", []string{"__joss_socket_alloc_receive_buffer", "__joss_alloc_leaf_text", "__joss_alloc_leaf_bytes"}, 1, TypeI64},
		{"__joss_bytes_new", []string{"joss_bytes_new"}, 2, TypeI64},
		{"__joss_mutex_new", []string{"fn_Mutex_new"}, 0, TypeI64},
		{"__joss_parse_statm_pages", nil, 2, TypeI64},
		{"__joss_managed_object_receiver", nil, 1, TypeI64},
		{"__joss_managed_object_exception", []string{"joss_exception_receiver"}, 1, TypeI64},
		{"__joss_managed_object_throw", []string{"joss_exception_box"}, 2, TypeI64},
		{"__joss_managed_object_slot", nil, 2, TypeI64},
		{"__joss_managed_object_read", []string{"joss_obj_resolved_read"}, 3, TypeI64},
		{"__joss_managed_object_read_text", []string{"joss_obj_resolved_read_text"}, 3, TypeI64},
		{"__joss_managed_object_write", []string{"joss_obj_resolved_write"}, 4, TypeVoid},
		{"__joss_managed_object_new", []string{"joss_obj_new"}, 2, TypeI64},
		{"__joss_managed_object_find", nil, 2, TypeI64},
		{"__joss_managed_object_get", []string{"joss_obj_get_field_i64", "joss_map_get_i64"}, 2, TypeI64},
		{"__joss_managed_object_text", []string{"joss_obj_get_field_str", "joss_map_get_str"}, 2, TypeI64},
		{"__joss_managed_object_set", []string{"joss_obj_set_field_i64", "joss_obj_set_field_str", "joss_map_set_i64", "joss_map_set_str"}, 3, TypeVoid},
		{"__joss_managed_string_byte", []string{"fn___joss_byte_string"}, 1, TypeI64},
		{"__joss_managed_string_binary_length", []string{"fn___joss_binary_length"}, 1, TypeI64},
		{"__joss_managed_string_header", nil, 1, TypeI64},
		{"__joss_managed_string_word_equal", []string{"joss_word_equal"}, 2, TypeBool},
		{"__joss_managed_string_binary", nil, 1, TypeBool},
		{"__joss_managed_string_length", []string{"__joss_rt_strlen"}, 1, TypeI64},
		{"__joss_managed_string_data", nil, 1, TypeI64},
		{"__joss_managed_string_copy", nil, 3, TypeVoid},
		{"__joss_managed_string_concat", []string{"joss_str_concat", "fn_str_concat"}, 2, TypeI64},
		{"__joss_managed_string_append_int", []string{"joss_str_concat_i64"}, 2, TypeI64},
		{"__joss_managed_string_compare", []string{"__joss_rt_strcmp"}, 2, TypeI64},
		{"__joss_box_value", []string{"joss_box_value"}, 2, TypeI64},
		{"__joss_managed_closure_alloc", []string{"joss_closure_alloc"}, 2, TypeI64},
		{"__joss_managed_closure_prepare", []string{"joss_closure_prepare_call"}, 2, TypeI64},
		{"__joss_managed_map_read", nil, 1, TypeI64},
		{"__joss_managed_map_write", nil, 2, TypeVoid},
		{"__joss_managed_map_new", []string{"joss_map_new"}, 0, TypeI64},
		{"__joss_managed_map_compare", nil, 2, TypeI64},
		{"__joss_managed_map_len", nil, 1, TypeI64},
		{"__joss_managed_map_length", []string{"fn_count", "fn_len", "joss_arr_len", "fn_joss_map_len", "joss_map_len"}, 1, TypeI64},
		{"__joss_managed_map_hash", nil, 1, TypeI64},
		{"__joss_managed_map_hash_find", nil, 3, TypeI64},
		{"__joss_managed_map_hash_insert_slot", nil, 4, TypeVoid},
		{"__joss_managed_map_hash_slot_of", nil, 3, TypeI64},
		{"__joss_managed_map_find", nil, 3, TypeI64},
		{"__joss_managed_map_reserve", nil, 2, TypeI64},
		{"__joss_managed_map_key_at", []string{"fn_joss_map_key_at", "joss_map_key_at"}, 2, TypeI64},
		{"__joss_managed_map_val_at", []string{"fn_joss_map_val_at", "joss_map_val_at"}, 2, TypeI64},
		{"__joss_managed_map_set", nil, 3, TypeVoid},
		{"__joss_managed_map_get", nil, 2, TypeI64},
		{"__joss_managed_map_has", []string{"fn_array_key_exists"}, 2, TypeI64},
		{"__joss_managed_map_delete", []string{"joss_map_delete_i64"}, 2, TypeVoid},
		{"__joss_managed_array_read_int", []string{"joss_arr_read_int"}, 2, TypeI64},
		{"__joss_managed_array_write_int", []string{"joss_arr_write_int"}, 3, TypeVoid},
		{"__joss_managed_array_get", []string{"joss_arr_get"}, 4, TypeI64},
		{"__joss_managed_array_set", []string{"joss_arr_set"}, 4, TypeVoid},
		{"__joss_managed_array_new", []string{"joss_arr_new"}, 1, TypeI64},
		{"__joss_managed_array_reserve", []string{"__joss_arr_ensure_cap"}, 2, TypeVoid},
		{"__joss_managed_array_push", []string{"fn_append", "fn_array_push", "joss_arr_push_i64", "joss_arr_push_str"}, 2, TypeI64},
		{"__joss_managed_array_last", []string{"fn_array_pop"}, 1, TypeI64},
	}
	reserved := map[string]bool{"__joss_gc_alloc": true, "__joss_active_arena": true, "__joss_managed_alloc": true, "joss_raw_byte": true, "joss_unbox_value": true}
	for _, name := range []string{"joss_future_reserve", "joss_future_rollback", "__joss_sched_spawn", "__joss_sched_start_worker", "__joss_sched_wake_one", "joss_sched_event_lock", "joss_sched_event_unlock", "joss_future_cancel_store", "joss_future_cancel_release",
		"joss_native_worker_capacity", "joss_worker_capacity_publish", "joss_worker_active_cpus",
		"joss_crypto_cpuid", "joss_crypto_aes128", "joss_crypto_aes256", "joss_crypto_clmul64"} {
		reserved[name] = true
	}
	reserved["__joss_os_alloc_pages"] = true
	reserved["__joss_os_free_pages"] = true
	for _, entry := range entries {
		graph.LiveFunctions[entry.name] = true
		reserved[entry.name] = true
		for _, alias := range entry.aliases {
			reserved[alias] = true
		}
	}
	for name := range prog.Functions {
		if reserved[name] || reserved["fn_"+name] || reserved[strings.TrimPrefix(name, "fn_")] {
			return fmt.Errorf("reserved collection symbol %s", name)
		}
	}
	lib, err := lowerCachedRuntimeTemplate(prepared, "managed_array", graph)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		f := lib.Functions[entry.name]
		source := managedArraySource
		if strings.HasPrefix(entry.name, "__joss_managed_heap_") || entry.name == "__joss_managed_request_take" || strings.HasPrefix(entry.name, "__joss_managed_arena_") {
			source = managedHeapSource
		} else if entry.name == "__joss_future_start" || entry.name == "__joss_future_cancelled" {
			source = futureStartSource
		} else if entry.name == "__joss_sched_event_pool" {
			source = schedulerEventsSource
		} else if entry.name == "__joss_request_publish" || entry.name == "__joss_channel_share" || entry.name == "__joss_channel_validate" || entry.name == "__joss_iterator_tag" || entry.name == "__joss_generator_validate" {
			source = channelOwnerSource
		} else if entry.name == "__joss_managed_leaf_bytes" || entry.name == "__joss_bytes_new" || entry.name == "__joss_mutex_new" || entry.name == "__joss_parse_statm_pages" {
			source = managedLeafSource
		} else if strings.HasPrefix(entry.name, "__joss_managed_object_") {
			source = managedObjectSource
		} else if strings.HasPrefix(entry.name, "__joss_managed_map_") {
			source = managedMapSource
		} else if strings.HasPrefix(entry.name, "__joss_managed_closure_") {
			source = managedClosureSource
		} else if entry.name == "__joss_box_value" {
			source = managedBoxSource
		} else if strings.HasPrefix(entry.name, "__joss_managed_string_") {
			source = managedStringSource
		}
		if f == nil || f.SourceFile != source || len(f.Params) != entry.args || !f.ReturnType.Equal(entry.result) {
			return fmt.Errorf("invalid collection owner %s", entry.name)
		}
		for _, p := range f.Params {
			if !p.Type().Equal(TypeI64) {
				return fmt.Errorf("invalid collection argument %s", entry.name)
			}
		}
	}
	// An emitted owner may reference an earlier entry. Follow the resulting
	// relocations until every reachable owner has been published exactly once.
	emitted := make(map[string]bool)
	for {
		before := len(emitted)
		for _, entry := range entries {
			if emitted[entry.name] || !(referenced(entry.name, "fn_"+entry.name) || referenced(entry.aliases...)) {
				continue
			}
			for _, alias := range entry.aliases {
				label(alias)
			}
			if err := emit(lib.Functions[entry.name]); err != nil {
				return err
			}
			emitted[entry.name] = true
		}
		if len(emitted) == before {
			if late != nil {
				if err := late(); err != nil {
					return err
				}
				late = nil
				continue
			}
			return nil
		}
	}
}

// Managed array calls pass raw words. A string projection uses a valid empty
// string for absent entries. Other projections preserve the zero sentinel.
func managedIndexFlag(key Value) Value {
	if key.Type().Kind == TypeKindMixed {
		return NewConstInt(1, TypeI64)
	}
	return NewConstInt(0, TypeI64)
}

func intArrayIndex(array, index Value) bool {
	t := array.Type()
	return t.Kind == TypeKindArray && t.Elem != nil && t.Elem.Equal(TypeI64) && index.Type().Equal(TypeI64)
}

func (i *ArrayGetInst) ManagedCall() (string, []Value) {
	if i.Dest.Type().Equal(TypeI64) && intArrayIndex(i.Array, i.Index) {
		return "joss_arr_read_int", []Value{i.Array, i.Index}
	}
	var missing Value = NewConstInt(0, TypeI64)
	if i.Dest.Type().Kind == TypeKindString {
		missing = NewConstString("")
	}
	return "joss_arr_get", []Value{i.Array, i.Index, managedIndexFlag(i.Index), missing}
}

func (i *ArraySetInst) ManagedCall() (string, []Value) {
	if i.Val.Type().Equal(TypeI64) && intArrayIndex(i.Array, i.Index) {
		return "joss_arr_write_int", []Value{i.Array, i.Index, i.Val}
	}
	return "joss_arr_set", []Value{i.Array, i.Index, i.Val, managedIndexFlag(i.Index)}
}

const (
	managedArrayMagic   int64 = -6838082708466679807
	managedArrayMinAddr int64 = 4194304
	managedArrayMaxAddr int64 = 281474976710656
	managedArrayMaxLen  int64 = 1152921504606846967
)

// ExpandManagedIntArrayAccesses lowers verified array<i64> reads and writes
// into inline header/bounds checks with direct contiguous word loads/stores on
// the fast path and fallback calls to joss_arr_read_int/joss_arr_write_int on
// invalid headers, out-of-bounds indices, maps, or growth. When a read and a
// write share the same (array, index) in one basic block with no intervening
// aliasing write or call, the write reuses the read's validated slot pointer.
// When emitSlowArrayPoll is true, slow-path writes outside <std/ poll the GC
// before calling joss_arr_write_int so growth loops retain safepoints.
func ExpandManagedIntArrayAccesses(prog *Program, emitSlowArrayPoll bool) {
	if prog == nil {
		return
	}
	for _, fn := range prog.Functions {
		if fn == nil || fn.EntryBlock == nil || len(fn.Blocks) == 0 {
			continue
		}
		pollSlow := emitSlowArrayPoll && !strings.HasPrefix(fn.SourceFile, "<std/")
		expandManagedIntArrayAccessesInFunc(fn, pollSlow)
	}
}

func isFastIntArrayGet(inst *ArrayGetInst) bool {
	if inst == nil || inst.Dest == nil || !inst.Dest.Type().Equal(TypeI64) || !intArrayIndex(inst.Array, inst.Index) {
		return false
	}
	if inst.Array.ValueKind() == ValueKindConst {
		return false
	}
	if c, ok := inst.Index.(*ConstInt); ok && c.Val < 0 {
		return false
	}
	return true
}

func isFastIntArraySet(inst *ArraySetInst) bool {
	if inst == nil || inst.Val == nil || !inst.Val.Type().Equal(TypeI64) || !intArrayIndex(inst.Array, inst.Index) {
		return false
	}
	if inst.Array.ValueKind() == ValueKindConst {
		return false
	}
	if c, ok := inst.Index.(*ConstInt); ok && c.Val < 0 {
		return false
	}
	return true
}

func isConstArrayOrigin(val Value, localOnly map[int]bool, storesBySlot map[int][]Value, defsByID map[int]Instruction, visited map[int]bool) bool {
	if nilIR(val) {
		return true
	}
	if val.ValueKind() == ValueKindConst {
		return true
	}
	temp, ok := val.(*TempValue)
	if !ok || visited[temp.ID] {
		return false
	}
	visited[temp.ID] = true
	def, ok := defsByID[temp.ID]
	if !ok {
		return false
	}
	switch d := def.(type) {
	case *MoveInst:
		return isConstArrayOrigin(d.Src, localOnly, storesBySlot, defsByID, visited)
	case *CastInst:
		return isConstArrayOrigin(d.Val, localOnly, storesBySlot, defsByID, visited)
	case *LoadInst:
		ptr, ok := d.Ptr.(*TempValue)
		if !ok || !localOnly[ptr.ID] {
			return false
		}
		stores := storesBySlot[ptr.ID]
		if len(stores) == 0 {
			return false
		}
		for _, sv := range stores {
			if !isConstArrayOrigin(sv, localOnly, storesBySlot, defsByID, visited) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func expandManagedIntArrayAccessesInFunc(fn *Function, pollSlow bool) {
	localOnly := LocalOnlySlots(fn)
	defCounts := make(map[int]int)
	countTempDefsInBlocks(fn.Blocks, defCounts)
	defsByID := make(map[int]Instruction)
	storesBySlot := make(map[int][]Value)
	hasCandidate := false

	var scan func([]*BasicBlock)
	scan = func(blocks []*BasicBlock) {
		for _, b := range blocks {
			if b == nil {
				continue
			}
			fn.NextBlockID = max(fn.NextBlockID, b.ID+1)
			for _, inst := range b.Instructions {
				if dest := inst.Result(); dest != nil {
					fn.NextTempID = max(fn.NextTempID, dest.ID+1)
					if defCounts[dest.ID] == 1 {
						defsByID[dest.ID] = inst
					}
				}
				switch i := inst.(type) {
				case *StoreInst:
					if ptr, ok := i.Ptr.(*TempValue); ok && localOnly[ptr.ID] {
						storesBySlot[ptr.ID] = append(storesBySlot[ptr.ID], i.Val)
					}
				case *TryCatchInst:
					if ex, ok := i.CatchVarPtr.(*TempValue); ok {
						fn.NextTempID = max(fn.NextTempID, ex.ID+1)
					}
					scan(i.TryBlocks)
					scan(i.CatchBlocks)
				case *ArrayGetInst:
					if isFastIntArrayGet(i) {
						hasCandidate = true
					}
				case *ArraySetInst:
					if isFastIntArraySet(i) {
						hasCandidate = true
					}
				}
			}
		}
	}
	scan(fn.Blocks)
	if !hasCandidate {
		return
	}

	canExpand := func(arr Value) bool {
		return !isConstArrayOrigin(arr, localOnly, storesBySlot, defsByID, make(map[int]bool))
	}

	isPairSafeTemp := func(v Value) bool {
		if t, ok := v.(*TempValue); ok {
			return defCounts[t.ID] == 1
		}
		return true
	}

	// Only allocate entry-block stack slots for accesses that actually expand.
	var entryAllocas []Instruction
	addEntryAlloca := func(t Type, hint string) *TempValue {
		slot := fn.NewTemp(PtrType(t), hint)
		entryAllocas = append(entryAllocas, &AllocaInst{Dest: slot, AllocType: t})
		return slot
	}

	var expandBlocks func([]*BasicBlock) []*BasicBlock
	expandBlocks = func(blocks []*BasicBlock) []*BasicBlock {
		var out []*BasicBlock
		var coldBlocks []*BasicBlock
		for _, blk := range blocks {
			if blk == nil {
				continue
			}
			// Pre-scan this basic block to pair ArrayGetInst + ArraySetInst on the
			// exact same single-def (array, index) with no intervening mutation/call.
			pairedGetSlot := make(map[*ArrayGetInst]*TempValue)
			pairedSetSlot := make(map[*ArraySetInst]*TempValue)
			pending := make(map[arrayAccessKey]*ArrayGetInst)
			expandGet := make(map[*ArrayGetInst]bool)
			expandSet := make(map[*ArraySetInst]bool)
			anyInBlock := false

			for _, inst := range blk.Instructions {
				switch i := inst.(type) {
				case *ArrayGetInst:
					if isFastIntArrayGet(i) && canExpand(i.Array) {
						expandGet[i] = true
						anyInBlock = true
						if isPairSafeTemp(i.Array) && isPairSafeTemp(i.Index) {
							key := arrayAccessKey{arrVal: i.Array.String(), idxVal: i.Index.String()}
							pending[key] = i
						}
					}
				case *ArraySetInst:
					if isFastIntArraySet(i) && canExpand(i.Array) {
						expandSet[i] = true
						anyInBlock = true
						if isPairSafeTemp(i.Array) && isPairSafeTemp(i.Index) {
							key := arrayAccessKey{arrVal: i.Array.String(), idxVal: i.Index.String()}
							if getInst, ok := pending[key]; ok {
								slot := addEntryAlloca(TypeI64, "arr_pair_addr")
								pairedGetSlot[getInst] = slot
								pairedSetSlot[i] = slot
							}
						}
					}
					clear(pending)
				case *BinaryInst, *UnaryInst, *CompareInst, *CastInst, *MoveInst, *AllocaInst, *GlobalLoadInst:
					// Pure value computation cannot mutate heap array headers or storage.
				case *LoadInst:
					if ptr, ok := i.Ptr.(*TempValue); !ok || !localOnly[ptr.ID] {
						clear(pending)
					}
				case *StoreInst:
					if ptr, ok := i.Ptr.(*TempValue); !ok || !localOnly[ptr.ID] {
						clear(pending)
					}
				default:
					clear(pending)
				}
			}

			if !anyInBlock {
				for _, inst := range blk.Instructions {
					if tc, ok := inst.(*TryCatchInst); ok {
						tc.TryBlocks = expandBlocks(tc.TryBlocks)
						tc.CatchBlocks = expandBlocks(tc.CatchBlocks)
					}
				}
				out = append(out, blk)
				continue
			}

			savedBlocks := fn.Blocks
			fn.Blocks = nil
			cur := blk
			origInsts := blk.Instructions
			origTerm := blk.Terminator
			cur.Instructions = nil
			cur.Terminator = nil
			fn.Blocks = append(fn.Blocks, cur)

			for _, inst := range origInsts {
				if tc, ok := inst.(*TryCatchInst); ok {
					tc.TryBlocks = expandBlocks(tc.TryBlocks)
					tc.CatchBlocks = expandBlocks(tc.CatchBlocks)
					cur.AddInstruction(tc)
					continue
				}
				if getInst, ok := inst.(*ArrayGetInst); ok && expandGet[getInst] {
					var slowBlk *BasicBlock
					cur, slowBlk = emitFastIntArrayGet(fn, cur, getInst, addEntryAlloca(TypeI64, "arr_get_res"), pairedGetSlot[getInst])
					coldBlocks = append(coldBlocks, slowBlk)
					continue
				}
				if setInst, ok := inst.(*ArraySetInst); ok && expandSet[setInst] {
					var slowBlk *BasicBlock
					cur, slowBlk = emitFastIntArraySet(fn, cur, setInst, pairedSetSlot[setInst], pollSlow)
					coldBlocks = append(coldBlocks, slowBlk)
					continue
				}
				if cur != blk {
					if orig := blk.OriginOf(inst); orig != nil {
						cur.SetOrigin(inst, *orig)
					}
				}
				cur.AddInstruction(inst)
			}
			cur.SetTerminator(origTerm)
			out = append(out, fn.Blocks...)
			fn.Blocks = savedBlocks
		}
		if len(coldBlocks) == 0 {
			return out
		}
		if len(out) > 0 && out[len(out)-1].Terminator == nil {
			// Nested TryCatchInst regions use a nil terminator on the final block
			// to denote implicit fallthrough to the enclosing continuation.
			last := out[len(out)-1]
			out = append(out[:len(out)-1], coldBlocks...)
			return append(out, last)
		}
		return append(out, coldBlocks...)
	}

	fn.Blocks = expandBlocks(fn.Blocks)
	if len(entryAllocas) > 0 && len(fn.Blocks) > 0 {
		fn.EntryBlock = fn.Blocks[0]
		fn.EntryBlock.Instructions = append(entryAllocas, fn.EntryBlock.Instructions...)
	}
}

func emitManagedArrayHeaderChecks(fn *Function, cur *BasicBlock, arr Value, idx Value, slowBlk *BasicBlock) (Value, *BasicBlock) {
	arrI64 := fn.NewTemp(TypeI64, "arr_addr")
	cur.AddInstruction(&CastInst{Dest: arrI64, Val: arr, TargetType: TypeI64})

	delta := fn.NewTemp(TypeI64, "arr_addr_delta")
	cur.AddInstruction(&BinaryInst{Dest: delta, Op: OpSub, Left: arrI64, Right: NewConstInt(managedArrayMinAddr, TypeI64)})
	addrOK := fn.NewTemp(TypeBool, "arr_addr_ok")
	cur.AddInstruction(&CompareInst{Dest: addrOK, Op: OpCmpULt, Left: delta, Right: NewConstInt(managedArrayMaxAddr-managedArrayMinAddr, TypeI64)})

	hdrBlk := fn.NewBlock("arr_hdr")
	boundsBlk := fn.NewBlock("arr_bounds")
	fastBlk := fn.NewBlock("arr_fast")
	cur.SetTerminator(&BranchTerminator{Cond: addrOK, TrueBlock: hdrBlk, FalseBlock: slowBlk})

	tagPtr := fn.NewTemp(PtrType(TypeI64), "arr_tag_ptr")
	hdrBlk.AddInstruction(&CastInst{Dest: tagPtr, Val: arrI64, TargetType: PtrType(TypeI64)})
	tagVal := fn.NewTemp(TypeI64, "arr_tag")
	hdrBlk.AddInstruction(&LoadInst{Dest: tagVal, Ptr: tagPtr})
	tagOK := fn.NewTemp(TypeBool, "arr_tag_ok")
	hdrBlk.AddInstruction(&CompareInst{Dest: tagOK, Op: OpCmpEq, Left: tagVal, Right: NewConstInt(managedArrayMagic, TypeI64)})
	hdrBlk.SetTerminator(&BranchTerminator{Cond: tagOK, TrueBlock: boundsBlk, FalseBlock: slowBlk})

	lenAddr := fn.NewTemp(TypeI64, "arr_len_addr")
	boundsBlk.AddInstruction(&BinaryInst{Dest: lenAddr, Op: OpAdd, Left: arrI64, Right: NewConstInt(8, TypeI64)})
	lenPtr := fn.NewTemp(PtrType(TypeI64), "arr_len_ptr")
	boundsBlk.AddInstruction(&CastInst{Dest: lenPtr, Val: lenAddr, TargetType: PtrType(TypeI64)})
	lenVal := fn.NewTemp(TypeI64, "arr_len")
	boundsBlk.AddInstruction(&LoadInst{Dest: lenVal, Ptr: lenPtr})
	// Valid managedArrayMagic headers always enforce 0 <= len <= managedArrayMaxLen,
	// so negative idx fails unsigned comparison against lenVal as well.
	idxOK := fn.NewTemp(TypeBool, "arr_idx_ok")
	boundsBlk.AddInstruction(&CompareInst{Dest: idxOK, Op: OpCmpULt, Left: idx, Right: lenVal})
	boundsBlk.SetTerminator(&BranchTerminator{Cond: idxOK, TrueBlock: fastBlk, FalseBlock: slowBlk})

	dataAddr := fn.NewTemp(TypeI64, "arr_data_addr")
	fastBlk.AddInstruction(&BinaryInst{Dest: dataAddr, Op: OpAdd, Left: arrI64, Right: NewConstInt(24, TypeI64)})
	dataPtr := fn.NewTemp(PtrType(TypeI64), "arr_data_ptr")
	fastBlk.AddInstruction(&CastInst{Dest: dataPtr, Val: dataAddr, TargetType: PtrType(TypeI64)})
	dataVal := fn.NewTemp(TypeI64, "arr_data")
	fastBlk.AddInstruction(&LoadInst{Dest: dataVal, Ptr: dataPtr})
	off := fn.NewTemp(TypeI64, "arr_off")
	fastBlk.AddInstruction(&BinaryInst{Dest: off, Op: OpShl, Left: idx, Right: NewConstInt(3, TypeI64)})
	slotAddr := fn.NewTemp(TypeI64, "arr_slot_addr")
	fastBlk.AddInstruction(&BinaryInst{Dest: slotAddr, Op: OpAdd, Left: dataVal, Right: off})
	return slotAddr, fastBlk
}

func emitFastIntArrayGet(fn *Function, cur *BasicBlock, inst *ArrayGetInst, resSlot *TempValue, pairedSlot *TempValue) (*BasicBlock, *BasicBlock) {
	slowBlk := newColdBlock(fn, "arr_get_slow")
	slotAddr, fastBlk := emitManagedArrayHeaderChecks(fn, cur, inst.Array, inst.Index, slowBlk)
	mergeBlk := fn.NewBlock("arr_get_merge")

	slotPtr := fn.NewTemp(PtrType(TypeI64), "arr_slot_ptr")
	fastBlk.AddInstruction(&CastInst{Dest: slotPtr, Val: slotAddr, TargetType: PtrType(TypeI64)})
	elem := fn.NewTemp(TypeI64, "arr_elem")
	fastBlk.AddInstruction(&LoadInst{Dest: elem, Ptr: slotPtr})
	fastBlk.AddInstruction(&StoreInst{Val: elem, Ptr: resSlot})
	if pairedSlot != nil {
		fastBlk.AddInstruction(&StoreInst{Val: slotAddr, Ptr: pairedSlot})
	}
	fastBlk.SetTerminator(&JumpTerminator{Target: mergeBlk})

	slowElem := fn.NewTemp(TypeI64, "arr_slow_elem")
	slowBlk.AddInstruction(&CallRuntimeInst{Dest: slowElem, Func: "joss_arr_read_int", Args: []Value{inst.Array, inst.Index}})
	slowBlk.AddInstruction(&StoreInst{Val: slowElem, Ptr: resSlot})
	if pairedSlot != nil {
		slowBlk.AddInstruction(&StoreInst{Val: NewConstInt(0, TypeI64), Ptr: pairedSlot})
	}
	slowBlk.SetTerminator(&JumpTerminator{Target: mergeBlk})

	mergeBlk.AddInstruction(&LoadInst{Dest: inst.Dest, Ptr: resSlot})
	return mergeBlk, slowBlk
}

func emitFastIntArraySet(fn *Function, cur *BasicBlock, inst *ArraySetInst, pairedSlot *TempValue, pollSlow bool) (*BasicBlock, *BasicBlock) {
	if pairedSlot != nil {
		slowBlk := newColdBlock(fn, "arr_set_slow")
		fastBlk := fn.NewBlock("arr_set_fast")
		mergeBlk := fn.NewBlock("arr_set_merge")

		addr := fn.NewTemp(TypeI64, "arr_pair_loaded")
		cur.AddInstruction(&LoadInst{Dest: addr, Ptr: pairedSlot})
		ok := fn.NewTemp(TypeBool, "arr_pair_ok")
		cur.AddInstruction(&CompareInst{Dest: ok, Op: OpCmpNe, Left: addr, Right: NewConstInt(0, TypeI64)})
		cur.SetTerminator(&BranchTerminator{Cond: ok, TrueBlock: fastBlk, FalseBlock: slowBlk})

		slotPtr := fn.NewTemp(PtrType(TypeI64), "arr_set_ptr")
		fastBlk.AddInstruction(&CastInst{Dest: slotPtr, Val: addr, TargetType: PtrType(TypeI64)})
		fastBlk.AddInstruction(&StoreInst{Val: inst.Val, Ptr: slotPtr})
		fastBlk.SetTerminator(&JumpTerminator{Target: mergeBlk})

		if pollSlow {
			slowBlk.AddInstruction(&CallInst{Callee: "__joss_memory_loop_poll"})
		}
		slowBlk.AddInstruction(&CallRuntimeInst{Func: "joss_arr_write_int", Args: []Value{inst.Array, inst.Index, inst.Val}})
		slowBlk.SetTerminator(&JumpTerminator{Target: mergeBlk})
		return mergeBlk, slowBlk
	}

	slowBlk := newColdBlock(fn, "arr_set_slow")
	slotAddr, fastBlk := emitManagedArrayHeaderChecks(fn, cur, inst.Array, inst.Index, slowBlk)
	mergeBlk := fn.NewBlock("arr_set_merge")

	slotPtr := fn.NewTemp(PtrType(TypeI64), "arr_set_ptr")
	fastBlk.AddInstruction(&CastInst{Dest: slotPtr, Val: slotAddr, TargetType: PtrType(TypeI64)})
	fastBlk.AddInstruction(&StoreInst{Val: inst.Val, Ptr: slotPtr})
	fastBlk.SetTerminator(&JumpTerminator{Target: mergeBlk})

	if pollSlow {
		slowBlk.AddInstruction(&CallInst{Callee: "__joss_memory_loop_poll"})
	}
	slowBlk.AddInstruction(&CallRuntimeInst{Func: "joss_arr_write_int", Args: []Value{inst.Array, inst.Index, inst.Val}})
	slowBlk.SetTerminator(&JumpTerminator{Target: mergeBlk})
	return mergeBlk, slowBlk
}

func newColdBlock(fn *Function, prefix string) *BasicBlock {
	id := fn.NextBlockID
	fn.NextBlockID++
	return NewBasicBlock(id, fmt.Sprintf("%s%d", prefix, id))
}

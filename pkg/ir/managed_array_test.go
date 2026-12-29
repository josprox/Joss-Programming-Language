package ir

import "testing"

func TestManagedArrayRuntimeIsolation(t *testing.T) {
	prog := NewProgram("direct")
	main := NewFunction("main", TypeI64)
	main.EntryBlock.SetTerminator(&ReturnTerminator{Val: NewConstInt(0, TypeI64)})
	prog.AddFunction(main)
	labels := map[string]bool{}
	owners := map[string]bool{}
	err := EmitManagedCollections(prog, func(...string) bool { return true }, func(name string) {
		if labels[name] {
			t.Fatalf("duplicate %s", name)
		}
		labels[name] = true
	}, func(f *Function) error {
		if (f.SourceFile != futureStartSource && f.SourceFile != channelOwnerSource && f.SourceFile != schedulerEventsSource && f.SourceFile != managedHeapSource && f.SourceFile != managedLeafSource && f.SourceFile != managedArraySource && f.SourceFile != managedMapSource && f.SourceFile != managedClosureSource && f.SourceFile != managedBoxSource && f.SourceFile != managedObjectSource && f.SourceFile != managedStringSource) || len(f.Blocks) == 0 {
			t.Fatalf("invalid owner %s", f.Name)
		}
		switch f.Name {
		case "__joss_managed_map_hash", "__joss_managed_map_hash_find", "__joss_managed_map_hash_insert_slot", "__joss_managed_map_hash_slot_of", "__joss_managed_map_find", "__joss_managed_map_get", "__joss_managed_map_set":
			for _, blk := range f.Blocks {
				for _, inst := range blk.Instructions {
					if call, ok := inst.(*CallInst); ok && (call.Callee == "__joss_managed_map_read" || call.Callee == "__joss_managed_map_write") {
						t.Fatalf("hot map path %s must not call cold helper %s", f.Name, call.Callee)
					}
				}
			}
		}
		owners[f.Name] = true
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(owners) != 83 || !owners["__joss_managed_map_read"] || !owners["__joss_managed_map_write"] || !owners["__joss_managed_map_hash"] || !owners["__joss_managed_map_hash_find"] || !owners["__joss_managed_map_hash_insert_slot"] || !owners["__joss_managed_map_hash_slot_of"] || !owners["__joss_iterator_tag"] || !owners["__joss_generator_validate"] || !owners["__joss_managed_heap_release"] || !owners["__joss_managed_heap_sweep"] || !owners["__joss_future_cancelled"] || !owners["__joss_future_start"] || !owners["__joss_managed_arena_detach"] || !owners["__joss_managed_arena_finish"] || !owners["__joss_managed_arena_scope_begin"] || !owners["__joss_managed_arena_scope_end"] || !owners["__joss_managed_arena_scope_destroy"] || !owners["__joss_managed_arena_sync"] || !owners["__joss_managed_arena_switch"] || !owners["__joss_managed_arena_used"] || !owners["__joss_managed_arena_begin"] || !owners["__joss_managed_arena_pause"] || !owners["__joss_managed_arena_resume"] || !owners["__joss_managed_arena_reset"] || !owners["__joss_managed_heap_link"] || !owners["__joss_managed_request_take"] || !owners["__joss_managed_heap_promote"] || !owners["__joss_request_publish"] || !owners["__joss_channel_share"] || !owners["__joss_channel_validate"] || !owners["__joss_sched_event_pool"] || !owners["__joss_managed_object_throw"] || !owners["__joss_managed_object_exception"] || !owners["__joss_managed_arena_allocate"] || !owners["__joss_managed_heap_allocate"] || !owners["__joss_managed_leaf_bytes"] || !owners["__joss_bytes_new"] || !owners["__joss_mutex_new"] || !owners["__joss_parse_statm_pages"] || !owners["__joss_managed_string_byte"] || !owners["__joss_managed_string_binary_length"] || !owners["__joss_managed_object_receiver"] || !owners["__joss_managed_object_slot"] || !owners["__joss_box_value"] || len(prog.Functions) != 1 || prog.Functions["main"] != main {
		t.Fatal("array library incomplete or changed input IR")
	}
	for _, alias := range []string{"__joss_alloc_leaf_bytes", "__joss_alloc_leaf_text", "__joss_socket_alloc_receive_buffer", "joss_bytes_new", "fn_Mutex_new", "fn___joss_byte_string", "fn___joss_binary_length", "joss_obj_resolved_read", "joss_obj_resolved_read_text", "joss_obj_resolved_write", "joss_obj_new", "joss_obj_get_field_i64", "joss_map_get_i64", "joss_obj_get_field_str", "joss_map_get_str", "joss_obj_set_field_i64", "joss_obj_set_field_str", "joss_map_set_i64", "joss_map_set_str", "joss_word_equal", "__joss_rt_strlen", "__joss_rt_strcmp", "joss_str_concat", "joss_str_concat_i64", "fn_str_concat", "joss_box_value", "joss_closure_alloc", "joss_closure_prepare_call", "joss_arr_read_int", "joss_arr_write_int", "joss_arr_new", "__joss_arr_ensure_cap", "fn_append", "fn_array_push", "joss_arr_push_i64", "joss_arr_push_str", "fn_array_pop", "joss_arr_get", "joss_arr_set", "joss_map_new", "fn_array_key_exists", "joss_map_delete_i64", "fn_joss_map_key_at", "fn_joss_map_val_at", "fn_count", "joss_generator_is_valid"} {
		if !labels[alias] {
			t.Fatalf("missing alias %s", alias)
		}
	}
	for _, name := range []string{"__joss_alloc_leaf_bytes", "__joss_alloc_leaf_text", "__joss_socket_alloc_receive_buffer", "joss_bytes_new", "fn_Mutex_new", "__joss_parse_statm_pages", "fn___joss_byte_string", "fn___joss_binary_length", "joss_obj_resolved_read", "joss_obj_resolved_read_text", "joss_obj_resolved_write", "joss_obj_new", "joss_obj_get_field_i64", "joss_map_get_i64", "joss_obj_get_field_str", "joss_map_get_str", "joss_obj_set_field_i64", "joss_obj_set_field_str", "joss_map_set_i64", "joss_map_set_str", "joss_word_equal", "__joss_rt_strlen", "__joss_rt_strcmp", "joss_str_concat", "joss_str_concat_i64", "fn_str_concat", "joss_box_value", "joss_closure_alloc", "fn_joss_box_value", "__joss_box_value", "fn_joss_closure_prepare_call", "__joss_managed_closure_alloc", "__joss_managed_closure_prepare", "__joss_managed_array_push", "joss_arr_get", "fn_joss_arr_set", "joss_arr_new", "array_pop", "__joss_managed_map_compare", "joss_map_new", "array_key_exists", "__joss_managed_alloc", "__joss_managed_heap_allocate", "fn___joss_managed_heap_sweep", "__joss_managed_arena_allocate", "__joss_os_alloc_pages", "__joss_os_free_pages", "__joss_future_start", "fn___joss_future_start", "joss_future_reserve", "joss_future_rollback", "__joss_sched_spawn", "__joss_sched_start_worker", "__joss_sched_wake_one", "joss_sched_event_lock", "joss_sched_event_unlock", "joss_future_cancel_store", "fn_joss_future_cancel_release", "fn_joss_native_worker_capacity", "joss_worker_capacity_publish", "fn_joss_worker_active_cpus"} {
		collision := NewProgram("conflict")
		collision.AddFunction(NewFunction(name, TypeI64))
		if err := EmitManagedCollections(collision, func(...string) bool { return true }, func(string) { t.Fatal("published a label before validating all symbols") }, func(*Function) error { return nil }); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestManagedIntIndexABI(t *testing.T) {
	f := NewFunction("access", TypeVoid)
	for _, tc := range []struct {
		array, key, val Type
		fast            bool
	}{
		{ArrayType(TypeI64), TypeI64, TypeI64, true},
		{ArrayType(TypeI64), TypeMixed, TypeI64, false},
		{ArrayType(TypeString), TypeI64, TypeString, false},
		{ArrayType(TypeMixed), TypeI64, TypeI64, false},
		{TypeMixed, TypeI64, TypeI64, false},
		{ArrayType(TypeI64), TypeI64, TypeMixed, false},
	} {
		a := f.AddParam("array", tc.array)
		k := f.AddParam("key", tc.key)
		v := f.NewTemp(tc.val, "value")
		get, g := (&ArrayGetInst{Array: a, Index: k, Dest: v}).ManagedCall()
		set, s := (&ArraySetInst{Array: a, Index: k, Val: v}).ManagedCall()
		if tc.fast {
			if get != "joss_arr_read_int" || set != "joss_arr_write_int" || len(g) != 2 || len(s) != 3 {
				t.Fatal("typed integer ABI lost")
			}
		} else if get != "joss_arr_get" || set != "joss_arr_set" || len(g) != 4 || len(s) != 4 {
			t.Fatalf("incorrect specialization: %+v", tc)
		}
		if g[0] != a || g[1] != k || s[0] != a || s[1] != k || s[2] != v {
			t.Fatal("argument order")
		}
	}
}

func TestManagedCollectionsFollowReferences(t *testing.T) {
	refs := map[string]bool{"fn_array_key_exists": true}
	referenced := func(names ...string) bool {
		for _, name := range names {
			if refs[name] {
				return true
			}
		}
		return false
	}
	seen := map[string]bool{}
	err := EmitManagedCollections(NewProgram("lookup"), referenced, func(string) {}, func(f *Function) error {
		if seen[f.Name] {
			t.Fatalf("duplicate owner %s", f.Name)
		}
		seen[f.Name] = true
		switch f.Name {
		case "__joss_managed_map_has":
			refs["fn___joss_managed_map_find"] = true
		case "__joss_managed_map_find":
			refs["__joss_managed_map_compare"] = true
		case "__joss_managed_map_compare":
		default:
			t.Fatalf("unused owner %s", f.Name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) != 3 {
		t.Fatalf("incomplete lookup dependencies: %v", seen)
	}
}

func TestLateManagedStringReferences(t *testing.T) {
	refs := map[string]bool{"joss_box_value": true}
	emitted := map[string]int{}
	late := 0
	err := EmitManagedRuntime(NewProgram("late"), func(names ...string) bool {
		for _, n := range names {
			if refs[n] {
				return true
			}
		}
		return false
	}, func(string) {}, func(f *Function) error {
		emitted[f.Name]++
		if f.Name == "__joss_managed_string_length" {
			refs["fn___joss_managed_string_binary"] = true
		}
		return nil
	}, func() error { late++; refs["__joss_rt_strlen"] = true; return nil })
	if err != nil || late != 1 || len(emitted) != 3 || emitted["__joss_box_value"] != 1 || emitted["__joss_managed_string_length"] != 1 || emitted["__joss_managed_string_binary"] != 1 {
		t.Fatal(emitted, late, err)
	}
}

func TestManagedLeafAliases(t *testing.T) {
	for _, name := range []string{"__joss_socket_alloc_receive_buffer", "__joss_alloc_leaf_text", "__joss_alloc_leaf_bytes"} {
		t.Run(name, func(t *testing.T) {
			count := 0
			label := false
			err := EmitManagedCollections(NewProgram("leaf"), func(names ...string) bool {
				for _, candidate := range names {
					if name == candidate {
						return true
					}
				}
				return false
			}, func(n string) {
				if n == name {
					label = true
				}
			}, func(f *Function) error {
				if f.Name != "__joss_managed_leaf_bytes" || f.SourceFile != managedLeafSource {
					t.Fatalf("unexpected owner %s", f.Name)
				}
				count++
				return nil
			})
			if err != nil || count != 1 || !label {
				t.Fatalf("leaf owners=%d label=%t error=%v", count, label, err)
			}
		})
	}
}

func TestExpandManagedIntArrayAccesses(t *testing.T) {
	t.Run("paired_get_set_shares_check_and_verifies", func(t *testing.T) {
		prog := NewProgram("paired")
		fn := NewFunction("main", TypeI64)
		fn.SourceFile = "main.joss"
		arr := fn.AddParam("arr", ArrayType(TypeI64))
		idx := fn.AddParam("idx", TypeI64)
		val := fn.NewTemp(TypeI64, "val")
		sum := fn.NewTemp(TypeI64, "sum")
		fn.EntryBlock.AddInstruction(&ArrayGetInst{Dest: val, Array: arr, Index: idx})
		fn.EntryBlock.AddInstruction(&BinaryInst{Dest: sum, Op: OpAdd, Left: val, Right: NewConstInt(1, TypeI64)})
		fn.EntryBlock.AddInstruction(&ArraySetInst{Array: arr, Index: idx, Val: sum})
		fn.EntryBlock.SetTerminator(&ReturnTerminator{Val: sum})
		prog.AddFunction(fn)

		ExpandManagedIntArrayAccesses(prog, true)
		if err := NewVerifier().Verify(prog); err != nil {
			t.Fatalf("Verify failed: %v", err)
		}
		var headerChecks, slowPolls, readFallbacks, writeFallbacks, pairLoads int
		for _, blk := range fn.Blocks {
			for _, inst := range blk.Instructions {
				switch i := inst.(type) {
				case *ArrayGetInst, *ArraySetInst:
					t.Fatalf("unexpanded array op remained: %T", i)
				case *CompareInst:
					if i.Op == OpCmpEq {
						if c, ok := i.Right.(*ConstInt); ok && c.Val == managedArrayMagic {
							headerChecks++
						}
					}
					if i.Op == OpCmpNe {
						pairLoads++
					}
				case *CallInst:
					if i.Callee == "__joss_memory_loop_poll" {
						slowPolls++
					}
				case *CallRuntimeInst:
					if i.Func == "joss_arr_read_int" {
						readFallbacks++
					}
					if i.Func == "joss_arr_write_int" {
						writeFallbacks++
					}
				}
			}
		}
		if headerChecks != 1 || pairLoads != 1 || slowPolls != 1 || readFallbacks != 1 || writeFallbacks != 1 {
			t.Fatalf("counts header=%d pair=%d poll=%d read=%d write=%d", headerChecks, pairLoads, slowPolls, readFallbacks, writeFallbacks)
		}
	})

	t.Run("intervening_call_breaks_pairing", func(t *testing.T) {
		prog := NewProgram("unpaired")
		fn := NewFunction("main", TypeI64)
		fn.SourceFile = "main.joss"
		arr := fn.AddParam("arr", ArrayType(TypeI64))
		idx := fn.AddParam("idx", TypeI64)
		val := fn.NewTemp(TypeI64, "val")
		fn.EntryBlock.AddInstruction(&ArrayGetInst{Dest: val, Array: arr, Index: idx})
		fn.EntryBlock.AddInstruction(&CallInst{Callee: "mutate"})
		fn.EntryBlock.AddInstruction(&ArraySetInst{Array: arr, Index: idx, Val: val})
		fn.EntryBlock.SetTerminator(&ReturnTerminator{Val: val})
		prog.AddFunction(fn)

		ExpandManagedIntArrayAccesses(prog, true)
		if err := NewVerifier().Verify(prog); err != nil {
			t.Fatalf("Verify failed: %v", err)
		}
		headerChecks := 0
		for _, blk := range fn.Blocks {
			for _, inst := range blk.Instructions {
				if cmp, ok := inst.(*CompareInst); ok && cmp.Op == OpCmpEq {
					if c, ok := cmp.Right.(*ConstInt); ok && c.Val == managedArrayMagic {
						headerChecks++
					}
				}
			}
		}
		if headerChecks != 2 {
			t.Fatalf("expected 2 separate header checks after call, got %d", headerChecks)
		}
	})

	t.Run("stdlib_skips_slow_loop_poll", func(t *testing.T) {
		prog := NewProgram("std_arr")
		fn := NewFunction("helper", TypeVoid)
		fn.SourceFile = "<std/example.joss>"
		arr := fn.AddParam("arr", ArrayType(TypeI64))
		idx := fn.AddParam("idx", TypeI64)
		fn.EntryBlock.AddInstruction(&ArraySetInst{Array: arr, Index: idx, Val: NewConstInt(5, TypeI64)})
		fn.EntryBlock.SetTerminator(&ReturnTerminator{})
		prog.AddFunction(fn)

		ExpandManagedIntArrayAccesses(prog, true)
		if err := NewVerifier().Verify(prog); err != nil {
			t.Fatalf("Verify failed: %v", err)
		}
		for _, blk := range fn.Blocks {
			for _, inst := range blk.Instructions {
				if call, ok := inst.(*CallInst); ok && call.Callee == "__joss_memory_loop_poll" {
					t.Fatal("stdlib function must not receive __joss_memory_loop_poll")
				}
			}
		}
	})

	t.Run("skips_non_i64_null_and_negative_const", func(t *testing.T) {
		prog := NewProgram("skip")
		fn := NewFunction("main", TypeI64)
		fn.SourceFile = "main.joss"
		arrI64 := fn.AddParam("a", ArrayType(TypeI64))
		arrMixed := fn.AddParam("m", ArrayType(TypeMixed))
		idxMixed := fn.AddParam("mi", TypeMixed)

		nullSlot := fn.NewTemp(PtrType(ArrayType(TypeI64)), "null_ptr")
		fn.EntryBlock.AddInstruction(&AllocaInst{Dest: nullSlot, AllocType: ArrayType(TypeI64)})
		fn.EntryBlock.AddInstruction(&StoreInst{Val: NewConstNull(PtrType(TypeVoid)), Ptr: nullSlot})
		nullLoaded := fn.NewTemp(ArrayType(TypeI64), "null_arr")
		fn.EntryBlock.AddInstruction(&LoadInst{Dest: nullLoaded, Ptr: nullSlot})

		fn.EntryBlock.AddInstruction(&ArrayGetInst{Dest: fn.NewTemp(TypeI64, "g_neg"), Array: arrI64, Index: NewConstInt(-1, TypeI64)})
		fn.EntryBlock.AddInstruction(&ArraySetInst{Array: arrI64, Index: NewConstInt(-1, TypeI64), Val: NewConstInt(1, TypeI64)})
		fn.EntryBlock.AddInstruction(&ArrayGetInst{Dest: fn.NewTemp(TypeI64, "g_null"), Array: nullLoaded, Index: NewConstInt(0, TypeI64)})
		fn.EntryBlock.AddInstruction(&ArraySetInst{Array: nullLoaded, Index: NewConstInt(0, TypeI64), Val: NewConstInt(1, TypeI64)})
		fn.EntryBlock.AddInstruction(&ArrayGetInst{Dest: fn.NewTemp(TypeMixed, "g_mix"), Array: arrMixed, Index: NewConstInt(0, TypeI64)})
		fn.EntryBlock.AddInstruction(&ArrayGetInst{Dest: fn.NewTemp(TypeI64, "g_didx"), Array: arrI64, Index: idxMixed})
		fn.EntryBlock.SetTerminator(&ReturnTerminator{Val: NewConstInt(0, TypeI64)})
		prog.AddFunction(fn)

		ExpandManagedIntArrayAccesses(prog, true)
		if err := NewVerifier().Verify(prog); err != nil {
			t.Fatalf("Verify failed: %v", err)
		}
		if len(fn.Blocks) != 1 {
			t.Fatalf("expected no block splitting for skipped accesses, got %d blocks", len(fn.Blocks))
		}
	})
}

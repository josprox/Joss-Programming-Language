package ir

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func gunzipTestBytes(t *testing.T, gz string) string {
	t.Helper()
	gr, err := gzip.NewReader(strings.NewReader(gz))
	if err != nil {
		t.Fatalf("gzip.NewReader failed: %v", err)
	}
	defer gr.Close()
	raw, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("gzip read failed: %v", err)
	}
	return string(raw)
}

func TestCompressStaticGzip(t *testing.T) {
	if gz, ok := compressStaticGzip([]byte(strings.Repeat("a", 127))); ok || gz != "" {
		t.Fatalf("expected <128 bytes not to compress, got ok=%v len=%d", ok, len(gz))
	}

	// Deterministic pseudo-random incompressible payload >= 128 bytes
	incompressible := make([]byte, 256)
	var state uint32 = 0x12345678
	for i := range incompressible {
		state = state*1664525 + 1013904223
		incompressible[i] = byte(state >> 24)
	}
	if gz, ok := compressStaticGzip(incompressible); ok || gz != "" {
		t.Fatalf("expected incompressible payload not to compress, got ok=%v len=%d", ok, len(gz))
	}

	html := strings.Repeat("<div class=\"card\"><span>Hello Joss</span></div>\n", 8)
	gz, ok := compressStaticGzip([]byte(html))
	if !ok {
		t.Fatal("expected compressible HTML >= 128 bytes to compress")
	}
	if len(gz)*100 > len(html)*85 {
		t.Fatalf("expected >= 15%% savings, got gz=%d raw=%d", len(gz), len(html))
	}
	if got := gunzipTestBytes(t, gz); got != html {
		t.Fatalf("round-trip mismatch: got %d bytes, want %d bytes", len(got), len(html))
	}
}

func TestCompressViewStaticChunks(t *testing.T) {
	prog := NewProgram("view_compress_test")
	// Provide __joss_gzip_decompress signature so NewVerifier accepts CallInst.
	decFn := NewFunction("__joss_gzip_decompress", TypeString)
	decFn.AddParam("input", TypeString)
	decFn.EntryBlock.SetTerminator(&ReturnTerminator{Val: NewConstString("")})
	prog.AddFunction(decFn)

	fn := NewFunction("__joss_view_0", TypeString)
	fn.AddParam("__data", PtrType(StructType("map", nil)))
	prog.AddFunction(fn)

	chunkA := strings.Repeat("<section class=\"hero\"><h1>Welcome</h1></section>\n", 6)
	chunkB := strings.Repeat("<footer class=\"site-footer\"><p>Joss Native</p></footer>\n", 6)
	chunkC := strings.Repeat("<aside class=\"sidebar\"><ul><li>Item</li></ul></aside>\n", 6)
	chunkD := strings.Repeat("<article class=\"post\"><p>Body</p></article>\n", 6)
	chunkE := strings.Repeat("<nav class=\"crumb\"><span>Home</span></nav>\n", 6)
	shortStr := "<div>short</div>"

	entry := fn.EntryBlock
	ptr := fn.NewTemp(PtrType(TypeString), "out_ptr")
	entry.AddInstruction(&AllocaInst{Dest: ptr, AllocType: TypeString})
	// StoreInst with compressible string
	entry.AddInstruction(&StoreInst{Val: NewConstString(chunkA), Ptr: ptr})
	// MoveInst with identical chunkA -> should reuse same decTmp in same block
	mvDest := fn.NewTemp(TypeString, "mv_dst")
	entry.AddInstruction(&MoveInst{Dest: mvDest, Src: NewConstString(chunkA)})
	// CallRuntimeInst str_concat with chunkB and shortStr (shortStr untouched)
	concatDest := fn.NewTemp(TypeString, "concat_dst")
	entry.AddInstruction(&CallRuntimeInst{
		Dest: concatDest,
		Func: "str_concat",
		Args: []Value{NewConstString(chunkB), NewConstString(shortStr)},
	})
	// Unrelated runtime call should NOT be rewritten
	otherRtDest := fn.NewTemp(TypeString, "other_rt")
	entry.AddInstruction(&CallRuntimeInst{
		Dest: otherRtDest,
		Func: "other_runtime",
		Args: []Value{NewConstString(chunkC)},
	})
	// CallBuiltinInst html_escape should be rewritten
	escDest := fn.NewTemp(TypeString, "esc_dst")
	entry.AddInstruction(&CallBuiltinInst{
		Dest:      escDest,
		BuiltinID: "html_escape",
		Args:      []Value{NewConstString(chunkC)},
	})

	// Nested TryCatchInst: try uses chunkA (must NOT reuse entry's decTmp across blocks), catch uses chunkD
	tryBlk := fn.NewBlock("try_blk")
	tryDest := fn.NewTemp(TypeString, "try_dst")
	tryBlk.AddInstruction(&MoveInst{Dest: tryDest, Src: NewConstString(chunkA)})
	tryBlk.SetTerminator(&JumpTerminator{Target: tryBlk}) // unused terminator for structural completeness

	catchBlk := fn.NewBlock("catch_blk")
	catchBlk.SetTerminator(&ReturnTerminator{Val: NewConstString(chunkD)})

	entry.AddInstruction(&TryCatchInst{
		ID:          1,
		TryBlocks:   []*BasicBlock{tryBlk},
		CatchVar:    "e",
		CatchBlocks: []*BasicBlock{catchBlk},
	})

	coldBlk := fn.NewBlock("cold_blk")
	coldBlk.SetTerminator(&ReturnTerminator{Val: NewConstString(chunkE)})
	entry.SetTerminator(&BranchTerminator{
		Cond:       NewConstBool(true),
		TrueBlock:  coldBlk,
		FalseBlock: coldBlk,
	})

	compressViewStaticChunks(fn)

	countDecompress := func(blk *BasicBlock) (bytesNew int, gzipDec int, payloads []string) {
		for _, inst := range blk.Instructions {
			if cr, ok := inst.(*CallRuntimeInst); ok && cr.Func == "joss_bytes_new" {
				bytesNew++
				if cs, ok := cr.Args[0].(*ConstString); ok {
					payloads = append(payloads, gunzipTestBytes(t, cs.Val))
				}
			}
			if ci, ok := inst.(*CallInst); ok && ci.Callee == "__joss_gzip_decompress" {
				gzipDec++
			}
		}
		return bytesNew, gzipDec, payloads
	}

	bn, gd, payloads := countDecompress(entry)
	// entry should have 3 distinct compressed chunks: chunkA (deduped across StoreInst & MoveInst), chunkB (str_concat), chunkC (html_escape)
	if bn != 3 || gd != 3 {
		t.Fatalf("entry expected 3 joss_bytes_new & 3 __joss_gzip_decompress, got %d and %d", bn, gd)
	}
	if payloads[0] != chunkA || payloads[1] != chunkB || payloads[2] != chunkC {
		t.Fatalf("unexpected entry decompressed payloads order/content")
	}

	// Verify StoreInst and MoveInst in entry share the exact same decTmp
	var storeVal, moveSrc Value
	var otherRtArg Value
	for _, inst := range entry.Instructions {
		switch i := inst.(type) {
		case *StoreInst:
			storeVal = i.Val
		case *MoveInst:
			moveSrc = i.Src
		case *CallRuntimeInst:
			if i.Func == "other_runtime" {
				otherRtArg = i.Args[0]
			}
		}
	}
	if storeVal == nil || storeVal != moveSrc {
		t.Fatalf("expected same-block dedup between StoreInst (%v) and MoveInst (%v)", storeVal, moveSrc)
	}
	if cs, ok := otherRtArg.(*ConstString); !ok || cs.Val != chunkC {
		t.Fatalf("expected non-str_concat CallRuntimeInst operand to remain ConstString, got %T", otherRtArg)
	}

	// Verify nested tryBlk, catchBlk, and coldBlk each got their own local decompression (no cross-block hoisting)
	if bnTry, gdTry, pTry := countDecompress(tryBlk); bnTry != 1 || gdTry != 1 || pTry[0] != chunkA {
		t.Fatalf("tryBlk expected 1 local decompress of chunkA, got bn=%d gd=%d", bnTry, gdTry)
	}
	if bnCatch, gdCatch, pCatch := countDecompress(catchBlk); bnCatch != 1 || gdCatch != 1 || pCatch[0] != chunkD {
		t.Fatalf("catchBlk expected 1 local decompress of chunkD, got bn=%d gd=%d", bnCatch, gdCatch)
	}
	if bnCold, gdCold, pCold := countDecompress(coldBlk); bnCold != 1 || gdCold != 1 || pCold[0] != chunkE {
		t.Fatalf("coldBlk expected 1 local decompress of chunkE, got bn=%d gd=%d", bnCold, gdCold)
	}
	if ret, ok := coldBlk.Terminator.(*ReturnTerminator); !ok {
		t.Fatal("missing ReturnTerminator")
	} else if _, isConst := ret.Val.(*ConstString); isConst {
		t.Fatal("expected coldBlk ReturnTerminator.Val to be replaced with decTmp")
	}
}

func TestCompileProjectViewsToIR_DedupAndCompress(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("JOSS_HOT_RELOAD_URL", "")

	viewsDir := filepath.Join("app", "views")
	if err := os.MkdirAll(viewsDir, 0700); err != nil {
		t.Fatal(err)
	}
	bigHTML := strings.Repeat("<div class=\"panel\"><h2>Joss View Compression</h2><p>Static content chunk.</p></div>\n", 8)
	otherHTML := strings.Repeat("<section class=\"alt\"><p>Different view content.</p></section>\n", 8)

	if err := os.WriteFile(filepath.Join(viewsDir, "alpha.joss.html"), []byte(bigHTML), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(viewsDir, "beta.joss.html"), []byte(bigHTML), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(viewsDir, "gamma.joss.html"), []byte(otherHTML), 0600); err != nil {
		t.Fatal(err)
	}

	l := &Lowerer{prog: NewProgram("views_dedup")}
	entries, err := l.compileProjectViewsToIR("app/views")
	if err != nil {
		t.Fatalf("compileProjectViewsToIR failed: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected 3 view entries, got %d", len(entries))
	}
	if entries[0].fnName != "__joss_view_0" {
		t.Fatalf("expected alpha -> __joss_view_0, got %s", entries[0].fnName)
	}
	if entries[1].fnName != entries[0].fnName {
		t.Fatalf("expected duplicate beta to reuse %s, got %s", entries[0].fnName, entries[1].fnName)
	}
	if entries[2].fnName == entries[0].fnName {
		t.Fatalf("expected distinct gamma to have its own fnName, got %s", entries[2].fnName)
	}
	if l.prog.Functions["__joss_view_1"] != nil {
		t.Fatal("expected duplicate view __joss_view_1 not to be lowered into l.prog.Functions")
	}

	// Verify compressed chunks were emitted into __joss_view_0
	fn0 := l.prog.Functions[entries[0].fnName]
	if fn0 == nil {
		t.Fatalf("missing function %s", entries[0].fnName)
	}
	foundGzip := false
	for _, blk := range fn0.Blocks {
		for _, inst := range blk.Instructions {
			if ci, ok := inst.(*CallInst); ok && ci.Callee == "__joss_gzip_decompress" {
				foundGzip = true
			}
		}
	}
	if !foundGzip {
		t.Fatal("expected __joss_view_0 to emit __joss_gzip_decompress for large static HTML")
	}

	// Verify hot-reload mode disables dedup
	t.Setenv("JOSS_HOT_RELOAD_URL", "http://127.0.0.1:19000")
	lHot := &Lowerer{prog: NewProgram("views_hot")}
	hotEntries, err := lHot.compileProjectViewsToIR("app/views")
	if err != nil {
		t.Fatalf("compileProjectViewsToIR (hot reload) failed: %v", err)
	}
	if len(hotEntries) != 3 || hotEntries[0].fnName == hotEntries[1].fnName {
		t.Fatalf("expected hot-reload mode not to deduplicate views, got %+v", hotEntries)
	}
}

package ir

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/jossecurity/joss/pkg/analyzer"
)

type runtimeEntry struct {
	name, source string
	result       Type
	params       []Type
}

func (entry runtimeEntry) matches(f *Function) bool {
	if f == nil || f.SourceFile != entry.source || len(f.Params) != len(entry.params) || !f.ReturnType.Equal(entry.result) {
		return false
	}
	for n, arg := range entry.params {
		if !f.Params[n].Type().Equal(arg) {
			return false
		}
	}
	return true
}

type runtimeTemplateKey struct {
	prepared *analyzer.PreparedProgram
	name     string
	files    string
	funcs    string
	roots    string
}

var (
	runtimeTemplateMu    sync.RWMutex
	runtimeTemplateCache = make(map[runtimeTemplateKey]*Program)
)

// lowerCachedRuntimeTemplate caches immutable lowered+verified IR templates for
// embedded stdlib runtime groups (keyed by the immutable PreparedProgram pointer,
// module name, sorted live files/functions, and runtime roots) and always returns
// a fresh deep clone so callers can rename or link freely without cross-talk.
func lowerCachedRuntimeTemplate(prepared *analyzer.PreparedProgram, name string, graph *analyzer.ReachabilityGraph, options ...PipelineOptions) (*Program, error) {
	if prepared == nil || graph == nil {
		return LowerAndVerify(prepared, name, graph, options...)
	}
	var roots string
	if len(options) > 0 {
		opt := options[0]
		if len(opt.EncryptedEnvironment) != 0 || opt.DisableComplexityOptimizations || opt.DisableAutoDP || opt.EnableProfile || opt.CompilerProfiler != nil {
			return LowerAndVerify(prepared, name, graph, options...)
		}
		if len(opt.runtimeRoots) > 0 {
			sorted := slices.Clone(opt.runtimeRoots)
			slices.Sort(sorted)
			roots = strings.Join(sorted, "\x00")
		}
	}
	key := runtimeTemplateKey{
		prepared: prepared,
		name:     name,
		files:    strings.Join(slices.Sorted(maps.Keys(graph.LiveFiles)), "\x00"),
		funcs:    strings.Join(slices.Sorted(maps.Keys(graph.LiveFunctions)), "\x00"),
		roots:    roots,
	}
	runtimeTemplateMu.RLock()
	cached := runtimeTemplateCache[key]
	runtimeTemplateMu.RUnlock()
	if cached != nil {
		return cloneProgramTemplate(cached)
	}
	lib, err := LowerAndVerify(prepared, name, graph, options...)
	if err != nil {
		return nil, err
	}
	// Store an immutable snapshot separate from the copy handed to the caller.
	snapshot, err := cloneProgramTemplate(lib)
	if err != nil {
		return nil, err
	}
	runtimeTemplateMu.Lock()
	if existing := runtimeTemplateCache[key]; existing == nil {
		runtimeTemplateCache[key] = snapshot
	}
	runtimeTemplateMu.Unlock()
	return lib, nil
}

func cloneProgramTemplate(src *Program) (*Program, error) {
	if src == nil {
		return nil, nil
	}
	dst := &Program{
		Name:                src.Name,
		Globals:             make(map[string]*GlobalVar, len(src.Globals)),
		Functions:           make(map[string]*Function, len(src.Functions)),
		Types:               maps.Clone(src.Types),
		ClassLayouts:        make(map[string]*ClassLayout, len(src.ClassLayouts)),
		RuntimeRequirements: maps.Clone(src.RuntimeRequirements),
		ExternLibraries:     slices.Clone(src.ExternLibraries),
		Verified:            src.Verified,
	}
	for k, g := range src.Globals {
		if g == nil {
			continue
		}
		cp := *g
		dst.Globals[k] = &cp
	}
	for k, layout := range src.ClassLayouts {
		if layout == nil {
			continue
		}
		cp := *layout
		cp.FieldTypes = maps.Clone(layout.FieldTypes)
		cp.FieldOffsets = maps.Clone(layout.FieldOffsets)
		dst.ClassLayouts[k] = &cp
	}
	for k, fn := range src.Functions {
		if fn == nil {
			continue
		}
		cloned, err := cloneFunctionTemplate(fn)
		if err != nil {
			return nil, err
		}
		dst.Functions[k] = cloned
	}
	return dst, nil
}

func cloneFunctionTemplate(src *Function) (*Function, error) {
	dst := &Function{
		Name:        src.Name,
		Params:      make([]*ParamValue, len(src.Params)),
		DefaultArgs: slices.Clone(src.DefaultArgs),
		ReturnType:  src.ReturnType,
		NextTempID:  src.NextTempID,
		NextBlockID: src.NextBlockID,
		Attributes:  maps.Clone(src.Attributes),
		SourceFile:  src.SourceFile,
		SourceLine:  src.SourceLine,
	}
	valMap := make(map[Value]Value)
	for i, p := range src.Params {
		if p == nil {
			continue
		}
		cp := *p
		dst.Params[i] = &cp
		valMap[p] = &cp
	}
	blkMap := make(map[*BasicBlock]*BasicBlock, len(src.Blocks))
	var registerBlocks func([]*BasicBlock)
	registerBlocks = func(blocks []*BasicBlock) {
		for _, b := range blocks {
			if b == nil {
				continue
			}
			nb := NewBasicBlock(b.ID, b.Label)
			blkMap[b] = nb
			for _, inst := range b.Instructions {
				if tc, ok := inst.(*TryCatchInst); ok {
					registerBlocks(tc.TryBlocks)
					registerBlocks(tc.CatchBlocks)
				}
			}
		}
	}
	registerBlocks(src.Blocks)

	remap := func(v Value) Value {
		if v == nil {
			return nil
		}
		if mapped, ok := valMap[v]; ok {
			return mapped
		}
		return v
	}
	cloneTemp := func(t *TempValue) *TempValue {
		if t == nil {
			return nil
		}
		if existing, ok := valMap[t].(*TempValue); ok {
			return existing
		}
		cp := *t
		valMap[t] = &cp
		return &cp
	}
	// Pre-allocate cloned TempValues for all definitions so PhiInsts and
	// forward references resolve cleanly in one pass.
	var registerDefs func([]*BasicBlock)
	registerDefs = func(blocks []*BasicBlock) {
		for _, b := range blocks {
			if b == nil {
				continue
			}
			for _, inst := range b.Instructions {
				if tc, ok := inst.(*TryCatchInst); ok {
					if pt, ok := tc.CatchVarPtr.(*TempValue); ok && pt != nil && pt.Type().Kind == TypeKindString {
						cloneTemp(pt)
					}
					registerDefs(tc.TryBlocks)
					registerDefs(tc.CatchBlocks)
					continue
				}
				if d := inst.Result(); d != nil {
					cloneTemp(d)
				}
			}
		}
	}
	registerDefs(src.Blocks)

	var cloneBlocks func([]*BasicBlock) ([]*BasicBlock, error)
	cloneBlocks = func(blocks []*BasicBlock) ([]*BasicBlock, error) {
		out := make([]*BasicBlock, len(blocks))
		for bi, b := range blocks {
			if b == nil {
				continue
			}
			nb := blkMap[b]
			out[bi] = nb
			nb.Instructions = make([]Instruction, 0, len(b.Instructions))
			for _, inst := range b.Instructions {
				var ci Instruction
				switch i := inst.(type) {
				case *MoveInst:
					ci = &MoveInst{Dest: cloneTemp(i.Dest), Src: remap(i.Src)}
				case *AllocaInst:
					ci = &AllocaInst{Dest: cloneTemp(i.Dest), AllocType: i.AllocType}
				case *LoadInst:
					ci = &LoadInst{Dest: cloneTemp(i.Dest), Ptr: remap(i.Ptr)}
				case *StoreInst:
					ci = &StoreInst{Val: remap(i.Val), Ptr: remap(i.Ptr)}
				case *PhiInst:
					inc := make([]PhiIncoming, len(i.Incoming))
					for k, e := range i.Incoming {
						inc[k] = PhiIncoming{Block: blkMap[e.Block], Val: remap(e.Val)}
					}
					ci = &PhiInst{Dest: cloneTemp(i.Dest), Incoming: inc}
				case *GlobalLoadInst:
					ci = &GlobalLoadInst{Dest: cloneTemp(i.Dest), GlobalName: i.GlobalName}
				case *GlobalStoreInst:
					ci = &GlobalStoreInst{Val: remap(i.Val), GlobalName: i.GlobalName}
				case *BinaryInst:
					ci = &BinaryInst{Dest: cloneTemp(i.Dest), Op: i.Op, Left: remap(i.Left), Right: remap(i.Right)}
				case *UnaryInst:
					ci = &UnaryInst{Dest: cloneTemp(i.Dest), Op: i.Op, Val: remap(i.Val)}
				case *CompareInst:
					ci = &CompareInst{Dest: cloneTemp(i.Dest), Op: i.Op, Left: remap(i.Left), Right: remap(i.Right)}
				case *CastInst:
					ci = &CastInst{Dest: cloneTemp(i.Dest), Val: remap(i.Val), TargetType: i.TargetType}
				case *BoxValueInst:
					ci = &BoxValueInst{Dest: cloneTemp(i.Dest), Val: remap(i.Val)}
				case *UnboxValueInst:
					ci = &UnboxValueInst{Dest: cloneTemp(i.Dest), Val: remap(i.Val)}
				case *CallInst:
					args := make([]Value, len(i.Args))
					for k, a := range i.Args {
						args[k] = remap(a)
					}
					ci = &CallInst{Dest: cloneTemp(i.Dest), Callee: i.Callee, Args: args}
				case *CallIndirectInst:
					args := make([]Value, len(i.Args))
					for k, a := range i.Args {
						args[k] = remap(a)
					}
					ci = &CallIndirectInst{Dest: cloneTemp(i.Dest), CalleeVal: remap(i.CalleeVal), Args: args}
				case *CallBuiltinInst:
					args := make([]Value, len(i.Args))
					for k, a := range i.Args {
						args[k] = remap(a)
					}
					ci = &CallBuiltinInst{Dest: cloneTemp(i.Dest), BuiltinID: i.BuiltinID, Args: args}
				case *CallPrimitiveMethodInst:
					args := make([]Value, len(i.Args))
					for k, a := range i.Args {
						args[k] = remap(a)
					}
					ci = &CallPrimitiveMethodInst{Dest: cloneTemp(i.Dest), TypeKind: i.TypeKind, MethodName: i.MethodName, Recv: remap(i.Recv), Args: args}
				case *CallHostServiceInst:
					args := make([]Value, len(i.Args))
					for k, a := range i.Args {
						args[k] = remap(a)
					}
					ci = &CallHostServiceInst{Dest: cloneTemp(i.Dest), ClassName: i.ClassName, MethodName: i.MethodName, Recv: remap(i.Recv), Args: args}
				case *CallRuntimeInst:
					args := make([]Value, len(i.Args))
					for k, a := range i.Args {
						args[k] = remap(a)
					}
					ci = &CallRuntimeInst{Dest: cloneTemp(i.Dest), Func: i.Func, Args: args}
				case *ExternCallInst:
					args := make([]Value, len(i.Args))
					for k, a := range i.Args {
						args[k] = remap(a)
					}
					ci = &ExternCallInst{Dest: cloneTemp(i.Dest), Symbol: i.Symbol, LibraryPath: i.LibraryPath, CallingConv: i.CallingConv, Args: args, RetType: i.RetType, ArgTypes: slices.Clone(i.ArgTypes)}
				case *NewObjectInst:
					ci = &NewObjectInst{Dest: cloneTemp(i.Dest), ClassName: i.ClassName}
				case *LoadFieldInst:
					ci = &LoadFieldInst{Dest: cloneTemp(i.Dest), Obj: remap(i.Obj), FieldName: i.FieldName}
				case *StoreFieldInst:
					ci = &StoreFieldInst{Val: remap(i.Val), Obj: remap(i.Obj), FieldName: i.FieldName}
				case *NewArrayInst:
					elems := make([]Value, len(i.Elements))
					for k, e := range i.Elements {
						elems[k] = remap(e)
					}
					ci = &NewArrayInst{Dest: cloneTemp(i.Dest), ElemType: i.ElemType, Elements: elems}
				case *ArrayGetInst:
					ci = &ArrayGetInst{Dest: cloneTemp(i.Dest), Array: remap(i.Array), Index: remap(i.Index)}
				case *ArraySetInst:
					ci = &ArraySetInst{Val: remap(i.Val), Array: remap(i.Array), Index: remap(i.Index)}
				case *NewMapInst:
					pairs := make([][2]Value, len(i.Pairs))
					for k, p := range i.Pairs {
						pairs[k] = [2]Value{remap(p[0]), remap(p[1])}
					}
					ci = &NewMapInst{Dest: cloneTemp(i.Dest), Pairs: pairs}
				case *MapGetInst:
					ci = &MapGetInst{Dest: cloneTemp(i.Dest), Map: remap(i.Map), Key: remap(i.Key)}
				case *MapSetInst:
					ci = &MapSetInst{Val: remap(i.Val), Map: remap(i.Map), Key: remap(i.Key)}
				case *MapDeleteInst:
					ci = &MapDeleteInst{Map: remap(i.Map), Key: remap(i.Key)}
				case *ThrowInst:
					ci = &ThrowInst{Val: remap(i.Val), SourceLine: i.SourceLine}
				case *TryCatchInst:
					tb, err := cloneBlocks(i.TryBlocks)
					if err != nil {
						return nil, err
					}
					cb, err := cloneBlocks(i.CatchBlocks)
					if err != nil {
						return nil, err
					}
					ci = &TryCatchInst{ID: i.ID, TryBlocks: tb, CatchBlocks: cb, CatchVar: i.CatchVar, CatchVarPtr: remap(i.CatchVarPtr)}
				default:
					return nil, fmt.Errorf("cloneFunctionTemplate: unsupported instruction %T in @%s", inst, src.Name)
				}
				if orig := b.OriginOf(inst); orig != nil {
					nb.SetOrigin(ci, *orig)
				}
				nb.Instructions = append(nb.Instructions, ci)
			}
			if b.Terminator != nil {
				switch t := b.Terminator.(type) {
				case *ReturnTerminator:
					nb.Terminator = &ReturnTerminator{Val: remap(t.Val)}
				case *JumpTerminator:
					nb.Terminator = &JumpTerminator{Target: blkMap[t.Target]}
				case *BranchTerminator:
					nb.Terminator = &BranchTerminator{Cond: remap(t.Cond), TrueBlock: blkMap[t.TrueBlock], FalseBlock: blkMap[t.FalseBlock]}
				case *UnreachableTerminator:
					nb.Terminator = &UnreachableTerminator{}
				default:
					return nil, fmt.Errorf("cloneFunctionTemplate: unsupported terminator %T in @%s", b.Terminator, src.Name)
				}
			}
		}
		return out, nil
	}

	clonedBlocks, err := cloneBlocks(src.Blocks)
	if err != nil {
		return nil, err
	}
	dst.Blocks = clonedBlocks
	dst.EntryBlock = blkMap[src.EntryBlock]
	return dst, nil
}

// linkRuntimeGroup validates a closed group of hooks as a unit. Lowering a
// caller may also emit a callee already present in a partial IR program.
// Verify both signatures, preserving the caller's original function objects.
func linkRuntimeGroup(prog *Program, prepare func() (*analyzer.PreparedProgram, error), entries ...runtimeEntry) (*Program, error) {
	if prog == nil || prog.Functions == nil {
		return nil, fmt.Errorf("missing runtime program")
	}
	missing := false
	for _, entry := range entries {
		if prog.Functions["fn_"+entry.name] != nil {
			return nil, fmt.Errorf("reserved runtime alias %s", entry.name)
		}
		if f := prog.Functions[entry.name]; f == nil {
			missing = true
		} else if !entry.matches(f) {
			return nil, fmt.Errorf("invalid %s owner or ABI", entry.name)
		}
	}
	if !missing {
		return prog, nil
	}
	prepared, err := prepare()
	if err != nil {
		return nil, err
	}
	graph := analyzer.NewReachabilityGraph("")
	for _, unit := range prepared.Units {
		graph.LiveFiles[unit.Path] = true
	}
	for _, entry := range entries {
		graph.LiveFunctions[entry.name] = true
	}
	library, err := lowerCachedRuntimeTemplate(prepared, entries[0].name, graph, PipelineOptions{runtimeRoots: slices.Sorted(maps.Keys(graph.LiveFunctions))})
	if err != nil {
		return nil, err
	}
	if len(library.Functions) != len(entries) {
		return nil, fmt.Errorf("unexpected runtime dependency in %s: %v", entries[0].name, slices.Sorted(maps.Keys(library.Functions)))
	}
	linked := *prog
	linked.Functions = maps.Clone(prog.Functions)
	for _, entry := range entries {
		f := library.Functions[entry.name]
		if !entry.matches(f) {
			return nil, fmt.Errorf("missing Joss owner %s", entry.name)
		}
		if linked.Functions[entry.name] == nil {
			linked.Functions[entry.name] = f
		}
	}
	return &linked, nil
}

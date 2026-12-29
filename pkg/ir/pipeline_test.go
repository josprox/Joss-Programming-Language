package ir_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/jossecurity/joss/pkg/analyzer"
	"github.com/jossecurity/joss/pkg/ir"
	"github.com/jossecurity/joss/pkg/parser"
)

func preparedForPipeline(t *testing.T, source string) *analyzer.PreparedProgram {
	t.Helper()
	parserInstance := parser.NewParser(parser.NewLexer(source))
	program := parserInstance.ParseProgram()
	if parseErrors := parserInstance.Errors(); len(parseErrors) > 0 {
		t.Fatalf("parse errors: %v", parseErrors)
	}
	return analyzer.PrepareProgram([]analyzer.SourceUnit{{Path: "pipeline_test.joss", Program: program}}, analyzer.NewEnvironment())
}

func TestLowerAndVerifyUsesOneValidatedIRPipeline(t *testing.T) {
	prepared := preparedForPipeline(t, `
		var $value = 40 + 2;
		print($value);
	`)
	program, err := ir.LowerAndVerify(prepared, "pipeline_test", nil)
	if err != nil {
		t.Fatalf("LowerAndVerify() error = %v", err)
	}
	if program == nil || program.Functions["main"] == nil {
		t.Fatal("LowerAndVerify() must return verified IR with a main function")
	}
}

func TestLowerAndVerifyAppliesTheCanonicalIROptimizations(t *testing.T) {
	prepared := preparedForPipeline(t, `
		var $value = 40 + 2;
		print($value);
	`)
	program, err := ir.LowerAndVerify(prepared, "optimized_pipeline_test", nil)
	if err != nil {
		t.Fatalf("LowerAndVerify() error = %v", err)
	}

	foundFoldedValue := false
	for _, function := range program.Functions {
		for _, block := range function.Blocks {
			for _, instruction := range block.Instructions {
				if binary, ok := instruction.(*ir.BinaryInst); ok && binary.Op == ir.OpAdd {
					if left, ok := binary.Left.(*ir.ConstInt); ok && left.Val == 40 {
						if right, ok := binary.Right.(*ir.ConstInt); ok && right.Val == 2 {
							t.Fatal("canonical pipeline left constant expression 40 + 2 unoptimized")
						}
					}
				}
				for _, operand := range instruction.Operands() {
					if folded, ok := operand.(*ir.ConstInt); ok && folded.Val == 42 {
						foundFoldedValue = true
					}
				}
			}
		}
	}
	if !foundFoldedValue {
		t.Fatalf("canonical PreparedProgram-to-IR pipeline did not retain a fold of 40 + 2 to 42:\n%s", program.Dump())
	}
}

func TestLowerAndVerifyReportsPipelineStage(t *testing.T) {
	_, err := ir.LowerAndVerify(nil, "invalid", nil)
	var pipelineErr *ir.PipelineError
	if !errors.As(err, &pipelineErr) || pipelineErr.Stage != "input" {
		t.Fatalf("expected input PipelineError, got %T (%v)", err, err)
	}

	prepared := preparedForPipeline(t, `yield 42`)
	_, err = ir.LowerAndVerify(prepared, "unsupported", nil)
	if !errors.As(err, &pipelineErr) || pipelineErr.Stage != "lowering" {
		t.Fatalf("expected lowering PipelineError, got %T (%v)", err, err)
	}
	if !strings.Contains(err.Error(), "yield") {
		t.Fatalf("pipeline error should preserve the underlying capability failure, got %v", err)
	}
}

func TestTypedEmptyArrayLiteralLowering(t *testing.T) {
	source := `
public class Box {
	public array<int> $ints = []
	public static array<float> $floats = []
	public func makeBools(): array<bool> {
		return []
	}
}
array<int> $ai = []
array<float> $af = []
array<bool> $ab = []
array $au = []
mixed $am = []
$ai = []
print(count($ai) + count($af) + count($ab) + count($au))
print($am)
var $box = new Box()
print(count($box->ints) + count($box->makeBools()) + count(Box::$floats))
`
	prog, err := ir.LowerAndVerify(preparedForPipeline(t, source), "empty_typed_arrays", nil)
	if err != nil {
		t.Fatalf("LowerAndVerify failed: %v", err)
	}
	counts := map[string]int{}
	for _, fn := range prog.Functions {
		for _, blk := range fn.Blocks {
			for _, inst := range blk.Instructions {
				if na, ok := inst.(*ir.NewArrayInst); ok && len(na.Elements) == 0 {
					counts[na.ElemType.String()]++
				}
			}
		}
	}
	// $ai init + $ai reassign + Box::$ints = 3 i64; $af + Box::$floats = 2 f64; $ab + makeBools = 2 bool; $au + $am = 2 mixed.
	if counts["i64"] != 3 || counts["f64"] != 2 || counts["bool"] != 2 || counts["mixed"] != 2 {
		t.Fatalf("unexpected empty new_array element types: %v", counts)
	}
}

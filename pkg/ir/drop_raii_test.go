package ir

import (
	"strings"
	"testing"

	"github.com/jossecurity/joss/pkg/parser"
)

func TestDropRAII_NonEscapingOwnAnnotatedAndVerified(t *testing.T) {
	fn := NewFunction("local_buf", TypeVoid)
	fn.EntryBlock.SetTerminator(&ReturnTerminator{})

	stmt := &parser.MethodStatement{
		Name: &parser.Identifier{Value: "local_buf"},
		Body: &parser.BlockStatement{
			Statements: []parser.Statement{
				&parser.LetStatement{
					Token: parser.Token{Literal: "own<JossBuffer>", Line: 2, Column: 1},
					Name:  &parser.Identifier{Value: "$buf"},
					Value: &parser.NewExpression{
						Class: &parser.Identifier{Value: "JossBuffer"},
					},
				},
			},
		},
	}

	annotateDropCandidates(fn, stmt)
	// Idempotency check
	annotateDropCandidates(fn, stmt)

	prog := NewProgram("test_drop_raii")
	prog.AddFunction(fn)

	if err := NewVerifier().Verify(prog); err != nil {
		t.Fatalf("IR verifier failed: %v", err)
	}
	if err := OptimizeProgram(prog); err != nil {
		t.Fatalf("OptimizeProgram failed: %v", err)
	}

	got := fn.Attributes["drop_candidates"]
	if !strings.Contains(got, "$buf") && !strings.Contains(got, "buf") {
		t.Fatalf("expected drop_candidates to include buf, got %q", got)
	}
	if fn.Attributes["drop_candidates_count"] != "1" {
		t.Fatalf("expected drop_candidates_count=1, got %q", fn.Attributes["drop_candidates_count"])
	}
	if n := VerifyDropCandidateAnnotations(prog); n != 1 {
		t.Fatalf("expected 1 annotated function, got %d", n)
	}
}

func TestDropRAII_ReturnedOrMovedOwnNotDropped(t *testing.T) {
	fnRet := NewFunction("ret_buf", TypeI64)
	fnRet.EntryBlock.SetTerminator(&ReturnTerminator{Val: NewConstInt(0, TypeI64)})

	stmtRet := &parser.MethodStatement{
		Name: &parser.Identifier{Value: "ret_buf"},
		Body: &parser.BlockStatement{
			Statements: []parser.Statement{
				&parser.LetStatement{
					Token: parser.Token{Literal: "own<JossBuffer>", Line: 2, Column: 1},
					Name:  &parser.Identifier{Value: "$buf"},
					Value: &parser.NewExpression{
						Class: &parser.Identifier{Value: "JossBuffer"},
					},
				},
				&parser.ReturnStatement{
					ReturnValue: &parser.Identifier{Value: "$buf"},
				},
			},
		},
	}

	annotateDropCandidates(fnRet, stmtRet)

	fnMove := NewFunction("move_buf", TypeVoid)
	fnMove.EntryBlock.SetTerminator(&ReturnTerminator{})

	stmtMove := &parser.MethodStatement{
		Name: &parser.Identifier{Value: "move_buf"},
		Body: &parser.BlockStatement{
			Statements: []parser.Statement{
				&parser.LetStatement{
					Token: parser.Token{Literal: "own<JossBuffer>", Line: 2, Column: 1},
					Name:  &parser.Identifier{Value: "$buf"},
					Value: &parser.NewExpression{
						Class: &parser.Identifier{Value: "JossBuffer"},
					},
				},
				&parser.ExpressionStatement{
					Expression: &parser.MoveExpression{
						Target: &parser.Identifier{Value: "$buf"},
					},
				},
			},
		},
	}

	annotateDropCandidates(fnMove, stmtMove)

	prog := NewProgram("test_drop_raii")
	prog.AddFunction(fnRet)
	prog.AddFunction(fnMove)

	if err := NewVerifier().Verify(prog); err != nil {
		t.Fatalf("IR verifier failed: %v", err)
	}
	if got := fnRet.Attributes["drop_candidates"]; got != "" {
		t.Fatalf("returned own<JossBuffer> must not be a drop candidate, got %q", got)
	}
	if got := fnMove.Attributes["drop_candidates"]; got != "" {
		t.Fatalf("moved own<JossBuffer> must not be a drop candidate, got %q", got)
	}
	if n := VerifyDropCandidateAnnotations(prog); n != 0 {
		t.Fatalf("expected 0 annotated functions, got %d", n)
	}
}

func TestDropRAII_LoopAndAsyncOwnVerified(t *testing.T) {
	fn := NewFunction("loop_buf", TypeVoid)
	fn.EntryBlock.SetTerminator(&ReturnTerminator{})

	stmt := &parser.MethodStatement{
		Name: &parser.Identifier{Value: "loop_buf"},
		Body: &parser.BlockStatement{
			Statements: []parser.Statement{
				&parser.WhileStatement{
					Condition: &parser.Boolean{Value: true},
					Body: &parser.BlockStatement{
						Statements: []parser.Statement{
							&parser.LetStatement{
								Token: parser.Token{Literal: "own<JossBuffer>", Line: 3, Column: 2},
								Name:  &parser.Identifier{Value: "$buf"},
								Value: &parser.NewExpression{
									Class: &parser.Identifier{Value: "JossBuffer"},
								},
							},
						},
					},
				},
			},
		},
	}

	annotateDropCandidates(fn, stmt)
	// Idempotency check
	annotateDropCandidates(fn, stmt)

	prog := NewProgram("test_drop_raii_loop")
	prog.AddFunction(fn)

	if err := NewVerifier().Verify(prog); err != nil {
		t.Fatalf("IR verifier failed: %v", err)
	}
	if err := OptimizeProgram(prog); err != nil {
		t.Fatalf("OptimizeProgram failed: %v", err)
	}

	got := fn.Attributes["drop_candidates"]
	if !strings.Contains(got, "$buf") && !strings.Contains(got, "buf") {
		t.Fatalf("expected drop_candidates to include buf, got %q", got)
	}
	if fn.Attributes["drop_candidates_count"] != "1" {
		t.Fatalf("expected drop_candidates_count=1, got %q", fn.Attributes["drop_candidates_count"])
	}
	if n := VerifyDropCandidateAnnotations(prog); n != 1 {
		t.Fatalf("expected 1 annotated function, got %d", n)
	}
}

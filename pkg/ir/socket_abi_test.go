package ir

import (
	"strings"
	"testing"
)

func TestWorkerSocketBindings(t *testing.T) {
	for _, target := range []string{"windows/amd64", "windows/arm64", "linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "android/arm64"} {
		t.Run(target, func(t *testing.T) {
			osName, arch, _ := strings.Cut(target, "/")
			p := NewProgram("worker_socket")
			required := map[string]string{
				"joss_socket_accept_fd":     "__joss_worker_tcp_accept",
				"joss_socket_read_platform": "__joss_worker_tcp_read",
				"joss_socket_send_platform": "__joss_worker_tcp_send",
				"__joss_sock_connect":       "__joss_worker_tcp_connect",
			}
			refs := func(names ...string) bool {
				for _, name := range names {
					if required[name] != "" {
						return true
					}
				}
				return false
			}
			var labels []string
			bound := map[string]string{}
			err := EmitSocketRuntime(p, osName, arch, true, refs, func(name string) {
				labels = append(labels, name)
			}, func(fn *Function) error {
				for _, label := range labels {
					if bound[label] != "" {
						t.Fatalf("duplicate binding %s", label)
					}
					bound[label] = fn.Name
				}
				labels = nil
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Functions) != 0 {
				t.Fatal("mutated input")
			}
			for label, owner := range required {
				if bound[label] != owner {
					t.Fatalf("%s bound to %q, want %s", label, bound[label], owner)
				}
			}
		})
	}
}

func makeTestFcntlFunc(name, source string, ret Type, paramTypes ...Type) *Function {
	fn := NewFunction(name, ret)
	fn.SourceFile = source
	for i, typ := range paramTypes {
		fn.AddParam(string(rune('a'+i)), typ)
	}
	return fn
}

func TestDarwinSharedFileSyscallFcntl(t *testing.T) {
	refs := func(names ...string) bool {
		for _, name := range names {
			if name == "__joss_socket_fcntl" {
				return true
			}
		}
		return false
	}

	for _, tc := range []struct {
		arch      string
		otherArch string
	}{
		{"amd64", "arm64"},
		{"arm64", "amd64"},
	} {
		t.Run("darwin/"+tc.arch, func(t *testing.T) {
			source := "<std/sys/file_syscalls.darwin-" + tc.arch + ".joss>"

			t.Run("valid_prelinked_reused_without_duplicate_emit", func(t *testing.T) {
				for _, cancellable := range []bool{false, true} {
					p := NewProgram("darwin_fcntl")
					p.AddFunction(makeTestFcntlFunc("__joss_file_syscall_fcntl", source, TypeI64, TypeI64, TypeI64, TypeI64))

					var labels []string
					emitted := map[string]int{}
					bound := map[string]string{}
					err := EmitSocketRuntime(p, "darwin", tc.arch, cancellable, refs, func(name string) {
						labels = append(labels, name)
					}, func(fn *Function) error {
						emitted[fn.Name]++
						for _, label := range labels {
							bound[label] = fn.Name
						}
						labels = nil
						return nil
					})
					if err != nil {
						t.Fatalf("cancellable=%v: unexpected error: %v", cancellable, err)
					}
					if emitted["__joss_darwin_socket_fcntl"] != 1 {
						t.Fatalf("cancellable=%v: __joss_darwin_socket_fcntl emitted %d times, want 1", cancellable, emitted["__joss_darwin_socket_fcntl"])
					}
					if bound["__joss_socket_fcntl"] != "__joss_darwin_socket_fcntl" {
						t.Fatalf("cancellable=%v: __joss_socket_fcntl bound to %q, want __joss_darwin_socket_fcntl", cancellable, bound["__joss_socket_fcntl"])
					}
					if emitted["__joss_file_syscall_fcntl"] != 0 {
						t.Fatalf("cancellable=%v: __joss_file_syscall_fcntl emitted %d times, want 0 (pre-linked owner must not be duplicated)", cancellable, emitted["__joss_file_syscall_fcntl"])
					}
					if len(labels) != 0 {
						t.Fatalf("cancellable=%v: dangling labels %v", cancellable, labels)
					}
				}
			})

			t.Run("rejects_spoofed_or_mismatched_owner", func(t *testing.T) {
				badCases := []struct {
					name string
					fn   *Function
				}{
					{"wrong_source", makeTestFcntlFunc("__joss_file_syscall_fcntl", "app.joss", TypeI64, TypeI64, TypeI64, TypeI64)},
					{"wrong_arch_source", makeTestFcntlFunc("__joss_file_syscall_fcntl", "<std/sys/file_syscalls.darwin-"+tc.otherArch+".joss>", TypeI64, TypeI64, TypeI64, TypeI64)},
					{"wrong_return_type", makeTestFcntlFunc("__joss_file_syscall_fcntl", source, TypeVoid, TypeI64, TypeI64, TypeI64)},
					{"wrong_arity", makeTestFcntlFunc("__joss_file_syscall_fcntl", source, TypeI64, TypeI64, TypeI64)},
					{"wrong_param_type", makeTestFcntlFunc("__joss_file_syscall_fcntl", source, TypeI64, TypeI64, TypeString, TypeI64)},
					{"reserved_fn_alias", makeTestFcntlFunc("fn___joss_file_syscall_fcntl", source, TypeI64, TypeI64, TypeI64, TypeI64)},
				}
				for _, bc := range badCases {
					t.Run(bc.name, func(t *testing.T) {
						p := NewProgram("darwin_fcntl_bad")
						p.AddFunction(bc.fn)
						err := EmitSocketRuntime(p, "darwin", tc.arch, false, refs, func(string) {}, func(*Function) error { return nil })
						if err == nil || !strings.Contains(err.Error(), "reserved socket owner __joss_file_syscall_fcntl") {
							t.Fatalf("got err=%v, want reserved socket owner __joss_file_syscall_fcntl", err)
						}
					})
				}
			})
		})
	}
}

// Synchronous HTTPS retains the final TLS alert even without an async listener.
// An ordinary synchronous client must not acquire the worker wait machinery.
func TestSocketFinalWriteReachability(t *testing.T) {
	for _, target := range []string{"windows/amd64", "windows/arm64", "linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "android/arm64"} {
		t.Run(target, func(t *testing.T) {
			osName, arch, _ := strings.Cut(target, "/")
			alias, owner := "__joss_socket_send_once", "__joss_linux_send_once"
			switch osName {
			case "windows":
				alias, owner = "__joss_win_socket_send", "__joss_worker_tcp_send_once"
			case "darwin":
				owner = "__joss_darwin_send_once"
			}
			for _, tc := range []struct {
				name              string
				async, dial, send bool
			}{
				{"plain", false, true, false}, {"alert", false, false, true}, {"client", false, true, true}, {"worker", true, true, true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					refs := func(names ...string) bool {
						for _, n := range names {
							if tc.send && n == alias || tc.dial && (n == "joss_dial_connect" || n == "joss_socket_send_platform") {
								return true
							}
						}
						return false
					}
					var labels []string
					bound := map[string]string{}
					emitted := map[string]bool{}
					err := EmitSocketRuntime(NewProgram("final_write"), osName, arch, tc.async, refs, func(n string) { labels = append(labels, n) }, func(fn *Function) error {
						if emitted[fn.Name] {
							t.Fatalf("duplicate owner %s", fn.Name)
						}
						emitted[fn.Name] = true
						for _, l := range labels {
							if bound[l] != "" {
								t.Fatalf("duplicate alias %s", l)
							}
							bound[l] = fn.Name
						}
						labels = nil
						if !tc.async {
							for _, block := range fn.Blocks {
								for _, inst := range block.Instructions {
									if call, ok := inst.(*ExternCallInst); ok {
										switch call.Symbol {
										case "WSAEventSelect", "__joss_win_WSAEventSelect", "WaitForMultipleObjects", "CreateThread", "__joss_win_wait_multiple", "__joss_win_socket_submit", "__joss_socket_event_pair":
											t.Errorf("unexpected worker import %s in %s", call.Symbol, fn.Name)
										}
									}
								}
							}
						}
						return nil
					})
					if err != nil {
						t.Fatal(err)
					}
					if tc.send && bound[alias] != owner {
						t.Errorf("%s bound to %q, want %s", alias, bound[alias], owner)
					}
					if !tc.send && (bound[alias] != "" || emitted[owner]) {
						t.Errorf("unused final write %s retained", owner)
					}
					if !tc.async {
						for _, name := range []string{"__joss_worker_tcp_dispatch", "__joss_socket_watch", "__joss_socket_unwatch", "__joss_socket_transfer", "__joss_win_socket_perform"} {
							if emitted[name] {
								t.Errorf("unexpected worker owner %s", name)
							}
						}
					}
				})
			}
		})
	}
}

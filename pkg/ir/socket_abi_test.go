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

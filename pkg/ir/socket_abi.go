package ir

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jossecurity/joss/pkg/analyzer"
)

// EmitSocketRuntime binds the synchronous TCP ABI for the independent wire
// backend. Use the same reference set and label callbacks as EmitManagedRuntime.
// All functions are freshly lowered. Never rewrite the caller's IR or the
// shared PreparedProgram, including when linking multiple targets in parallel.
func EmitSocketRuntime(prog *Program, osName, arch string, cancellable bool, referenced func(...string) bool, label func(string), emit func(*Function) error) error {
	if prog == nil || prog.Functions == nil {
		return fmt.Errorf("missing program for socket runtime")
	}
	lib := NewProgram("socket_abi")
	aliases := make(map[string][]string)
	refs := make(map[string]bool)
	needs := func(names ...string) bool {
		for _, name := range names {
			if refs[name] || referenced(name, strings.TrimPrefix(name, "fn_")) {
				return true
			}
		}
		return false
	}
	var pending []string
	mark := func(name string) { pending = append(pending, name) }
	add := func(f *Function) error {
		if lib.Functions[f.Name] != nil {
			return fmt.Errorf("duplicate socket owner %s", f.Name)
		}
		aliases[f.Name] = pending
		pending = nil
		lib.Functions[f.Name] = f
		for _, block := range f.Blocks {
			for _, inst := range block.Instructions {
				if call, ok := inst.(*ExternCallInst); ok && call.LibraryPath == "" {
					refs[call.Symbol] = true
				}
			}
		}
		return nil
	}
	if err := EmitSocketLifecycle(prog, needs, mark, add); err != nil {
		return err
	}
	// Normal builds already linked these owners. Direct IR clients receive
	// the same verified entry points and their byte-view dependencies.
	for _, entry := range []struct {
		name string
		link func(*Program) (*Program, error)
	}{
		{"__joss_dial_fd", LinkDial},
		{listenerEndpoint, LinkListener},
	} {
		if !needs("fn_" + entry.name) {
			continue
		}
		linked, err := entry.link(prog)
		if err != nil {
			return err
		}
		for _, name := range slices.Sorted(maps.Keys(linked.Functions)) {
			if prog.Functions[name] == nil {
				if err := add(linked.Functions[name]); err != nil {
					return err
				}
			}
		}
	}

	linux := osName == "linux" || osName == "android"
	platform := osName
	if osName == "android" {
		platform = "linux"
	}
	prepare := socketTransferLibraries[platform+"/"+arch]
	entries := socketABIEntries(osName, arch, cancellable)
	var active []socketABIEntry
	for _, entry := range entries {
		if needs(entry.aliases...) {
			active = append(active, entry)
		}
	}
	if len(active) == 0 && len(lib.Functions) == 0 && !(osName == "darwin" && needs("__joss_socket_send_once")) {
		return nil
	}
	if prepare == nil || (osName == "android" && arch != "arm64") {
		return fmt.Errorf("no socket ABI for %s/%s", osName, arch)
	}
	// A synchronous HTTPS client may retain a nonblocking final write without
	// retaining the worker scheduler. Darwin shares the dial mode helpers.
	if !cancellable && osName == "darwin" && (needs("joss_dial_connect") || needs("__joss_socket_send_once")) {
		mode := socketDialOnly
		if needs("__joss_socket_send_once") {
			mode = socketDialAndSend
			if !needs("joss_dial_connect") {
				mode = socketSendOnly
			}
		}
		if err := emitSocketPolicy(prog, osName, arch, mark, add, mode); err != nil {
			return err
		}
	}

	// The first group decodes addrinfo and sockaddr_in. Its imports select
	// the second group of target-specific primitives, never the reverse.
	for _, system := range []bool{false, true} {
		graph := analyzer.NewReachabilityGraph("")
		var selected []socketABIEntry
		for _, entry := range entries {
			if (entry.source != socketObjectSource) != system || !needs(entry.aliases...) {
				continue
			}
			graph.LiveFiles[entry.source] = true
			graph.LiveFunctions[entry.name] = true
			selected = append(selected, entry)
		}
		if len(selected) == 0 {
			continue
		}
		if cancellable && graph.LiveFiles[socketWindowsEvents] {
			for _, entry := range entries {
				if entry.source == socketWindowsEvents && strings.HasPrefix(entry.aliases[0], "__joss_win_") && !graph.LiveFunctions[entry.name] {
					graph.LiveFunctions[entry.name] = true
					selected = append(selected, entry)
				}
			}
			for _, name := range []string{"__joss_worker_tcp_dispatch", "__joss_socket_watch", "__joss_socket_unwatch", "__joss_win_socket_perform", "__joss_win_socket_restore", "__joss_win_socket_wait_ready"} {
				graph.LiveFunctions[name] = true
			}
		}
		if graph.LiveFiles[socketPosixEvents] {
			for _, entry := range entries {
				if entry.source != socketObjectSource && strings.HasPrefix(entry.aliases[0], "__joss_socket_") && !graph.LiveFunctions[entry.name] {
					graph.LiveFiles[entry.source] = true
					graph.LiveFunctions[entry.name] = true
					selected = append(selected, entry)
				}
			}
			for _, path := range []string{socketTransferSource, socketConnectSource, socketAcceptSource, socketPollSource} {
				graph.LiveFiles[path] = true
			}
			for _, name := range []string{"__joss_socket_poll", "__joss_socket_accept_wait", "__joss_socket_transfer", "__joss_socket_mode", "__joss_socket_flags", "__joss_socket_connect_wait", "__joss_worker_tcp_dispatch", "__joss_platform_would_block", "__joss_platform_connect_pending"} {
				graph.LiveFunctions[name] = true
			}
		}
		if system && osName == "darwin" {
			if graph.LiveFunctions["__joss_darwin_socket_fcntl"] {
				graph.LiveFiles["<std/sys/file_syscalls.darwin-"+arch+".joss>"] = true
				graph.LiveFunctions["__joss_file_syscall_fcntl"] = true
			}
			if graph.LiveFunctions["__joss_darwin_send_buffer"] || graph.LiveFunctions["__joss_darwin_connect_once"] || graph.LiveFunctions["__joss_darwin_socket_poll"] || graph.LiveFunctions["__joss_darwin_socket_error"] {
				graph.LiveFunctions["__joss_darwin_socket_result"] = true
				graph.LiveFiles["<std/mem/byte_view.joss>"] = true
				graph.LiveFunctions["__joss_mem_read_u32_le"] = true
			}
		}
		owner := socketObjectLibrary
		if system {
			owner = prepare
		}
		prepared, err := owner()
		if err != nil {
			return err
		}
		group, err := lowerCachedRuntimeTemplate(prepared, "socket_abi", graph)
		if err != nil {
			return err
		}
		for _, entry := range selected {
			f := group.Functions[entry.name]
			if !entry.matches(f) {
				return fmt.Errorf("invalid socket ABI for %s", entry.name)
			}
			for _, alias := range entry.aliases {
				if prog.Functions[alias] != nil || prog.Functions["fn_"+alias] != nil {
					return fmt.Errorf("reserved socket alias %s", alias)
				}
				aliases[f.Name] = append(aliases[f.Name], alias)
			}
		}
		for _, name := range slices.Sorted(maps.Keys(group.Globals)) {
			if lib.Globals[name] == nil {
				copied := *group.Globals[name]
				lib.Globals[name] = &copied
			}
		}
		for _, name := range slices.Sorted(maps.Keys(group.Functions)) {
			if name == "__joss_init_static_globals" {
				continue
			}
			names := aliases[name]
			if err := add(group.Functions[name]); err != nil {
				return err
			}
			aliases[name] = names
		}
	}
	for name, f := range lib.Functions {
		// Direct TCP can already have linked these exact owners. Never reuse
		// a different source unit or ABI.
		shared := runtimeEntry{}
		switch {
		case osName == "darwin" && name == "__joss_mem_read_u32_le":
			shared = runtimeEntry{name, "<std/mem/byte_view.joss>", TypeI64, []Type{TypeI64}}
		case osName == "darwin" && name == "__joss_file_syscall_fcntl":
			shared = runtimeEntry{name, "<std/sys/file_syscalls.darwin-" + arch + ".joss>", TypeI64, []Type{TypeI64, TypeI64, TypeI64}}
		case linux && name == "__joss_linux_tcp_close":
			shared = runtimeEntry{name, f.SourceFile, TypeI64, []Type{TypeI64}}
		}
		if prog.Functions["fn_"+name] != nil || prog.Functions[name] != nil &&
			(shared.name == "" || !shared.matches(f) || !shared.matches(prog.Functions[name])) {
			return fmt.Errorf("reserved socket owner %s", name)
		}
		if err := bindSocketImports(f, osName); err != nil {
			return err
		}
	}
	if err := NewVerifier().Verify(lib); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(lib.Functions)) {
		if prog.Functions[name] != nil && len(aliases[name]) == 0 {
			continue
		}
		for _, alias := range aliases[name] {
			label(alias)
		}
		if err := emit(lib.Functions[name]); err != nil {
			return err
		}
	}
	return nil
}

// bindSocketImports validates that the lowered socket owner retained only
// authorized platform imports. Import authority is assigned while lowering
// the embedded source, so this pass deliberately does not rewrite symbols.
func bindSocketImports(f *Function, osName string) error {
	if f == nil {
		return fmt.Errorf("nil socket owner")
	}
	for _, block := range f.Blocks {
		for _, inst := range block.Instructions {
			call, ok := inst.(*ExternCallInst)
			if !ok || call.LibraryPath == "" {
				continue
			}
			if osName != "windows" && strings.EqualFold(call.LibraryPath, "KERNEL32.dll") {
				return fmt.Errorf("Windows socket import %s in %s target", call.Symbol, osName)
			}
		}
	}
	return nil
}

type socketABIEntry struct {
	runtimeEntry
	aliases []string
}

func socketABIEntries(osName, arch string, cancellable bool) []socketABIEntry {
	var entries []socketABIEntry
	source := socketObjectSource
	bind := func(name string, arity int, aliases ...string) {
		args := make([]Type, arity)
		for i := range args {
			args[i] = TypeI64
		}
		entries = append(entries, socketABIEntry{runtimeEntry{name, source, TypeI64, args}, aliases})
	}
	entries = append(entries,
		socketABIEntry{runtimeEntry{"__joss_socket_resolve", source, TypeI64, []Type{TypeString, TypeString}}, []string{"joss_dial_resolve"}},
		socketABIEntry{runtimeEntry{"__joss_socket_free_addresses", source, TypeVoid, []Type{TypeI64}}, []string{"joss_dial_free"}},
	)
	source = socketObjectSource
	bind("__joss_socket_class_id", 0, "joss_socket_type_id")
	bind("__joss_socket_next_address", 1, "joss_dial_next")
	bind("__joss_socket_open_address", 1, "joss_dial_open")
	if osName == "linux" {
		bind("__joss_socket_connect_glibc", 2, "joss_dial_connect")
	} else {
		bind("__joss_socket_connect_bsd", 2, "joss_dial_connect")
	}
	if osName == "darwin" {
		if !cancellable {
			bind("__joss_socket_darwin_dial", 3, "__joss_sock_connect")
			bind("__joss_socket_darwin_accept", 1, "joss_socket_accept_fd")
		}
		bind("__joss_socket_bind_darwin", 2, "joss_listener_bind")
	} else {
		bind("__joss_socket_bind_ipv4", 2, "joss_listener_bind")
	}
	release := []string{"joss_socket_release", "joss_dial_release", "joss_listener_release"}
	if cancellable && osName != "windows" {
		source = socketPosixEvents
		bind("__joss_worker_tcp_accept", 1, "joss_socket_accept_fd")
		bind("__joss_worker_tcp_read", 3, "joss_socket_read_platform")
		bind("__joss_worker_tcp_send", 3, "joss_socket_send_platform")
		bind("__joss_worker_tcp_connect", 3, "__joss_sock_connect", "joss_linux_socket_connect")
		source = socketObjectSource
		release = append(release, "__joss_socket_close_fd")
	}
	if osName == "windows" || osName == "darwin" {
		bind("__joss_socket_listener_bsd", 0, "joss_listener_open")
		bind("__joss_socket_close_descriptor", 1, release...)
		bind("__joss_socket_listen_descriptor", 2, "joss_listener_start")
		if osName == "windows" && cancellable {
			bind("__joss_socket_receive_descriptor", 3, "__joss_socket_wait_read")
			source = socketWindowsEvents
			bind("__joss_worker_tcp_accept", 1, "joss_socket_accept_fd")
			bind("__joss_worker_tcp_read", 3, "joss_socket_read_platform")
			bind("__joss_worker_tcp_send", 3, "joss_socket_send_platform")
			bind("__joss_worker_tcp_connect", 3, "__joss_sock_connect")
			bind("__joss_worker_tcp_wait", 1, "__joss_win_wait_multiple")
			bind("__joss_worker_tcp_update", 2, "__joss_win_socket_update")
			bind("__joss_worker_tcp_cancelled", 1, "__joss_win_socket_check")
			bind("__joss_worker_tcp_send_once", 3, "__joss_win_socket_send")
			bind("__joss_worker_tcp_connect_once", 3, "__joss_win_socket_connect")
			return entries
		}
		if !cancellable {
			bind("__joss_socket_receive_descriptor", 3, "joss_socket_read_platform")
			bind("__joss_socket_send_descriptor", 3, "joss_socket_send_platform")
		}
		if osName == "windows" {
			bind("__joss_socket_accept_descriptor", 1, "joss_socket_accept_fd")
			source = socketWindowsEvents
			bind("__joss_worker_tcp_send_once", 3, "__joss_win_socket_send")
		} else {
			source = "<std/sys/socket_io.darwin.joss>"
			bind("__joss_darwin_send_buffer", 3, "__joss_darwin_send_raw")
			bind("__joss_darwin_socket_open", 3, "__joss_sock_socket")
			bind("__joss_darwin_socket_fcntl", 3, "__joss_socket_fcntl")
			bind("__joss_darwin_connect_once", 3, "__joss_socket_connect_once")
			bind("__joss_darwin_socket_poll", 1, "__joss_socket_poll_once")
			bind("__joss_darwin_socket_error", 3, "__joss_socket_error")
			if cancellable {
				bind("__joss_platform_nonblock_mask", 0, "__joss_socket_nonblock_mask")
				bind("__joss_darwin_send_once", 3, "__joss_socket_send_once")
				bind("__joss_darwin_receive_once", 3, "__joss_socket_recv_once")
				bind("__joss_darwin_accept_once", 1, "__joss_socket_accept_once")
			}
		}
	} else {
		bind("__joss_socket_listener_linux", 0, "joss_listener_open")
		source = "<std/sys/socket_io.linux-" + arch + ".joss>"
		bind("__joss_linux_send_once", 3, "__joss_socket_send_once")
		bind("__joss_linux_socket_open", 3, "__joss_sock_socket")
		if cancellable {
			bind("__joss_linux_connect_once", 3, "__joss_socket_connect_once")
			bind("__joss_linux_socket_error", 3, "__joss_socket_error")
			bind("__joss_linux_socket_fcntl", 3, "__joss_socket_fcntl")
			bind("__joss_platform_nonblock_mask", 0, "__joss_socket_nonblock_mask")
			bind("__joss_linux_socket_poll", 1, "__joss_socket_poll_once")
			bind("__joss_linux_recv_once", 3, "__joss_socket_recv_once")
			bind("__joss_linux_accept_once", 1, "__joss_socket_accept_once")
		} else {
			bind("__joss_linux_connect_once", 3, "__joss_sock_connect", "joss_linux_socket_connect")
			bind("__joss_linux_accept_once", 1, "joss_socket_accept_fd")
			bind("__joss_linux_socket_receive", 3, "joss_socket_read_platform")
			bind("__joss_linux_socket_send", 3, "joss_socket_send_platform")
		}
		bind("__joss_linux_socket_bind", 3, "__joss_sock_bind")
		bind("__joss_linux_socket_option", 5, "__joss_sock_setsockopt")
		bind("__joss_linux_socket_listen", 2, "joss_listener_start")
		source = "<std/sys/tcp_syscalls.linux-" + arch + ".joss>"
		bind("__joss_linux_tcp_close", 1, append(release, "__joss_sock_close")...)
	}
	return entries
}

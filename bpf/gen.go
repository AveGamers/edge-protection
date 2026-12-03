// Package bpf embeds the compiled XDP filter and the Go types derived from it.
//
// The object is built on the build host, never on an edge node: bpf2go runs
// clang here and the resulting ELF is embedded into the binary via go:embed.
// Edge nodes therefore need no compiler, which is a hard requirement for a
// product that ships to customer machines.
//
// Regenerate with `make bpf` after changing edge_filter.c or edge_filter.h.
// The generated files are committed so that a plain `go build` works without
// clang installed.
package bpf

//go:generate go tool bpf2go -go-package bpf -cc clang -target bpfel -type edge_config -type edge_block -type edge_lpm_v4 -type edge_lpm_v6 -type edge_port_key -type edge_port_value -type edge_bucket -type edge_event EdgeFilter edge_filter.c -- -O2 -g -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -Wall -Wextra -Wno-unused-parameter -Wno-compare-distinct-pointer-types

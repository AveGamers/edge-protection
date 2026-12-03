# Contributing

## Development setup

- Go: the version in `go.mod`.
- Node 22 for the web UI in `web/`.
- clang/llvm and libbpf-dev only to regenerate the BPF object (`make bpf`).

```bash
make build     # binaries into bin/
make test      # go test with the race detector (`go test ./...` also works)
make check     # formatting, vet, and tests
make lint      # vet and golangci-lint
make web       # rebuild the web UI
make bpf       # rebuild the BPF object
```

Run `golangci-lint` and, for shell scripts, `shellcheck` before submitting.

## Committed build artifacts

`web/dist` and the compiled BPF object (`bpf/edgefilter_bpfel.o`) are committed so
that edge nodes and release builds need no compiler or Node toolchain. Rebuild
and commit them whenever `web/src` or `bpf/*.c` / `bpf/*.h` change.

## Conventions

- Code, comments, and docs are in English. Comment only the important *why*.
- UI strings go through the i18n `t()` helper; add the German entry in
  `web/src/locales/de.ts`.
- BPF sources are dual-licensed GPL-2.0-only OR MIT; keep the SPDX headers.
- By contributing you agree that your work is licensed under the AGPL-3.0 (and
  the dual license for `bpf/`).

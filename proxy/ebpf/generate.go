package ebpf

// The objects are built for little and big endian and checked in, so that building Xray takes no C compiler.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.22.0 -go-package ebpf -tags linux -target bpfel,bpfeb -no-global-types -cflags "-O2 -g -Wall -Werror -mcpu=v3" capture bpf/capture.c

package ebpf

// The objects are built for little and big endian and checked in, so that building Xray takes no C compiler. What
// differs in legacy is told in capture.c.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.22.1-0.20261223201447-2192186692d5 -go-package ebpf -tags linux -target bpfel,bpfeb -no-global-types -cflags "-O2 -g -Wall -Werror -mcpu=v3" capture bpf/capture.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.22.1-0.20261223201447-2192186692d5 -go-package ebpf -tags linux -target bpfel,bpfeb -no-global-types -cflags "-O2 -g -Wall -Werror -mcpu=v1 -DLEGACY" legacy bpf/capture.c

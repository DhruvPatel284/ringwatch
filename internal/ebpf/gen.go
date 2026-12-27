package ebpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -tags linux -cc clang -cflags "-O2 -g -Wall -Werror -Wno-missing-declarations" -type event exec ../../bpf/exec_probe.c -- -I../../bpf -I../../bpf/headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -tags linux -cc clang -cflags "-O2 -g -Wall -Werror -Wno-missing-declarations" -type event file ../../bpf/file_probe.c -- -I../../bpf -I../../bpf/headers
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -tags linux -cc clang -cflags "-O2 -g -Wall -Werror -Wno-missing-declarations" -type event net ../../bpf/net_probe.c -- -I../../bpf -I../../bpf/headers

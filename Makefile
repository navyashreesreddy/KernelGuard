
CLANG = clang
GCC = gcc
BPFTOOL = bpftool

BPF_SRC = bpf/process_monitor.bpf.c
BPF_OBJ = build/process_monitor.bpf.o
SKEL = build/process_monitor.skel.h
USER_SRC = src/monitor.c
OUTPUT = build/monitor

CFLAGS = -g -O2
BPF_FLAGS = -g -O2 -target bpf -D__TARGET_ARCH_x86 -Iinclude
USER_FLAGS = -g -O2 -Iinclude -Ibuild

LIBBPF_FLAGS = $(shell pkg-config --cflags --libs libbpf)

.PHONY: all clean run

all: $(OUTPUT)

$(BPF_OBJ): $(BPF_SRC)
	mkdir -p build
	$(CLANG) $(BPF_FLAGS) -c $(BPF_SRC) -o $(BPF_OBJ)

$(SKEL): $(BPF_OBJ)
	$(BPFTOOL) gen skeleton $(BPF_OBJ) > $(SKEL)

$(OUTPUT): $(USER_SRC) $(SKEL)
	$(GCC) $(USER_FLAGS) $(USER_SRC) -o $(OUTPUT) $(LIBBPF_FLAGS)

run: all
	sudo ./$(OUTPUT)

clean:
	rm -rf build

# xdp-dns-loadgen Makefile
#
# Requer:
#   clang + clang-15, bpftool, libbpf (local em LIBBPF_DIR)
#   kernel 5.10+ com AF_XDP e BPF_PROG_TEST_RUN suporte
#
# Uso:
#   make            -> compila tudo
#   make clean      -> limpa artefatos
#   make run        -> executa com parâmetros padrão (precisa sudo)

# ----------------------------------------------------------------
# Toolchain
# ----------------------------------------------------------------
CC      = gcc
CLANG   = clang-15
BPFTOOL = bpftool

# ----------------------------------------------------------------
# Diretórios
# ----------------------------------------------------------------
SRC_DIR  = src
INC_DIR  = include
OBJ_DIR  = obj
BIN_DIR  = bin

LIBBPF_DIR    = /home/soares/Documentos/AtesN-DS/libbpf/src
LIBBPF_INC    = /home/soares/Documentos/AtesN-DS/libbpf/src
LIBBPF_UAPI   = /home/soares/Documentos/AtesN-DS/libbpf/include/uapi
KERN_INCLUDES  = /home/soares/Documentos/AtesN-DS/libbpf/include

$(shell mkdir -p $(OBJ_DIR) $(BIN_DIR) $(INC_DIR))

# ----------------------------------------------------------------
# Artefatos
# ----------------------------------------------------------------
BPF_SRC   = $(SRC_DIR)/loadgen.bpf.c
BPF_OBJ   = $(OBJ_DIR)/loadgen.bpf.o
SKEL_HDR  = $(INC_DIR)/loadgen.skel.h
USER_SRC  = $(SRC_DIR)/loadgen.c
TARGET    = $(BIN_DIR)/loadgen

# ----------------------------------------------------------------
# Flags
# ----------------------------------------------------------------
BPF_CFLAGS = -O2 -g \
             -target bpf \
             -D__TARGET_ARCH_x86 \
             -I$(LIBBPF_SRC) \
             -I$(KERN_INCLUDES) \
             -I$(LIBBPF_UAPI)

USER_CFLAGS = -O2 -g -Wall -Wextra \
              -I$(LIBBPF_SRC) \
              -I$(KERN_INCLUDES) \
              -I$(LIBBPF_UAPI) \
              -I$(INC_DIR)

USER_LDFLAGS = -L$(LIBBPF_DIR) \
               -l:libbpf.a \
               -lelf -lz \
               -lpthread -lm

# ----------------------------------------------------------------
# Phony
# ----------------------------------------------------------------
.PHONY: all clean run

all: $(TARGET)

# 1. Compile BPF kernel program
$(BPF_OBJ): $(BPF_SRC)
	@echo "  [CLANG-BPF] $<"
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

# 2. Generate skeleton header from BPF object
$(SKEL_HDR): $(BPF_OBJ)
	@echo "  [BPFTOOL]   Gerando skeleton: $@"
	$(BPFTOOL) gen skeleton $< > $@

# 3. Compile and link userspace
$(TARGET): $(USER_SRC) $(SKEL_HDR)
	@echo "  [GCC]       $<"
	$(CC) $(USER_CFLAGS) $< -o $@ $(USER_LDFLAGS)
	@echo "  => $(TARGET) pronto!"

clean:
	rm -f $(OBJ_DIR)/*.o $(SKEL_HDR) $(TARGET)

# ----------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------
run: $(TARGET)
	sudo $(TARGET) \
		--interface enp1s0f0 \
		--server 192.168.0.1 \
		--duration 30 \
		--domain example.com

run-unlimited: $(TARGET)
	sudo $(TARGET) \
		--interface enp1s0f0 \
		--server 192.168.0.1 \
		--duration 60 \
		--rate 0

# Verifica se o kernel suporta BPF_PROG_TEST_RUN
check-kernel:
	@uname -r
	@bpftool feature probe | grep -E "prog_test_run|xdp|xsk" || true

# Leshiy-AEGIS eBPF sock_ops Window Desync Makefile
#
# Builds and manages `aegis_wsize_desync.bpf.c` on Linux 5.8+ (Ubuntu 24.04+).
# No libbpf-dev or vmlinux.h required — compiles with stock clang.

CLANG      ?= clang
BPFTOOL    ?= bpftool
READELF    ?= readelf
OBJ        := aegis_wsize_desync.bpf.o
SRC        := aegis_wsize_desync.bpf.c

BPF_FS     ?= /sys/fs/bpf
PROG_PIN   ?= $(BPF_FS)/aegis_wsize_desync
MAP_DIR    ?= $(BPF_FS)/aegis_wsize
CGROUP_V2  ?= /sys/fs/cgroup
INSTALL_DIR ?= /opt/leshiy-aegis
UNIT_PATH  ?= /etc/systemd/system/aegis-wsize-desync.service

# Optional runtime config overrides for `make set-config`
PORT          ?= 443
ALT_PORT      ?= 0
INIT_RWND     ?= 1
CLAMP_WSIZE   ?= 1280
RESTORE_WSIZE ?= 4194304
UNCLAMP_BYTES ?= 2048
LISTEN_MSS    ?= 0
FLAGS         ?= 0

BPF_CFLAGS := -O2 -g -Wall -Wextra -Werror -target bpf

.PHONY: all build verify load unload reload status set-config disable enable install-systemd clean help

all: $(OBJ)

build: $(OBJ)

$(OBJ): $(SRC)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

verify: $(OBJ)
	@echo "==> Checking ELF sections & BTF metadata in $(OBJ)"
	$(READELF) -S $(OBJ) | grep -E 'sockops|\.maps|\.BTF|license'
	@echo "==> Checking exported BPF program & map symbols"
	$(READELF) -s $(OBJ) | grep -E 'aegis_wsize_desync|aegis_cfg|aegis_sk_state|aegis_stats|LICENSE'

load: $(OBJ)
	@test "$$(id -u)" -eq 0 || { echo "error: run with sudo / as root" >&2; exit 1; }
	@command -v $(BPFTOOL) >/dev/null 2>&1 || { echo "error: bpftool not found (apt install linux-tools-common linux-tools-$$(uname -r))" >&2; exit 1; }
	@test -d "$(CGROUP_V2)" || { echo "error: cgroup v2 mount not found at $(CGROUP_V2)" >&2; exit 1; }
	@if [ -e "$(PROG_PIN)" ]; then \
		echo "==> Detaching previous $(PROG_PIN) before reload"; \
		$(BPFTOOL) cgroup detach $(CGROUP_V2) sock_ops pinned $(PROG_PIN) 2>/dev/null || true; \
		rm -f "$(PROG_PIN)"; \
	fi
	@rm -rf "$(MAP_DIR)"
	@mkdir -p "$(MAP_DIR)"
	@echo "==> Loading $(OBJ) -> $(PROG_PIN) (maps -> $(MAP_DIR))"
	$(BPFTOOL) prog load $(OBJ) $(PROG_PIN) type sockops pinmaps $(MAP_DIR)
	@echo "==> Attaching sock_ops program to $(CGROUP_V2)"
	$(BPFTOOL) cgroup attach $(CGROUP_V2) sock_ops pinned $(PROG_PIN) multi
	@echo "==> Active. Check telemetry with: sudo make status"

unload:
	@test "$$(id -u)" -eq 0 || { echo "error: run with sudo / as root" >&2; exit 1; }
	@if [ -e "$(PROG_PIN)" ]; then \
		$(BPFTOOL) cgroup detach $(CGROUP_V2) sock_ops pinned $(PROG_PIN) 2>/dev/null || true; \
		rm -f "$(PROG_PIN)"; \
	fi
	@rm -rf "$(MAP_DIR)"
	@echo "==> Unloaded and unpinned aegis_wsize_desync"

reload: unload load

status:
	@test "$$(id -u)" -eq 0 || { echo "error: run with sudo / as root" >&2; exit 1; }
	@echo "==> Attached cgroup sock_ops programs on $(CGROUP_V2):"
	@$(BPFTOOL) cgroup show $(CGROUP_V2) sock_ops || true
	@echo ""
	@echo "==> Runtime config (aegis_cfg):"
	@if [ -e "$(MAP_DIR)/aegis_cfg" ]; then \
		$(BPFTOOL) map dump pinned $(MAP_DIR)/aegis_cfg; \
	else \
		echo "  (not loaded)"; \
	fi
	@echo ""
	@echo "==> Per-CPU counters (aegis_stats):"
	@if [ -e "$(MAP_DIR)/aegis_stats" ]; then \
		$(BPFTOOL) map dump pinned $(MAP_DIR)/aegis_stats; \
	else \
		echo "  (not loaded)"; \
	fi

# Encode 8x little-endian __u32 fields of `struct aegis_wsize_cfg` into hex bytes
# for `bpftool map update` without requiring Python.
set-config:
	@test "$$(id -u)" -eq 0 || { echo "error: run with sudo / as root" >&2; exit 1; }
	@test -e "$(MAP_DIR)/aegis_cfg" || { echo "error: map not loaded (run 'sudo make load' first)" >&2; exit 1; }
	@le32() { \
		v=$$1; \
		printf '%02x %02x %02x %02x ' \
			$$(( v & 255 )) \
			$$(( (v >> 8) & 255 )) \
			$$(( (v >> 16) & 255 )) \
			$$(( (v >> 24) & 255 )); \
	}; \
	HEX="$$(le32 $(PORT))$$(le32 $(ALT_PORT))$$(le32 $(INIT_RWND))$$(le32 $(CLAMP_WSIZE))$$(le32 $(RESTORE_WSIZE))$$(le32 $(UNCLAMP_BYTES))$$(le32 $(LISTEN_MSS))$$(le32 $(FLAGS))"; \
	echo "==> Updating aegis_cfg: port=$(PORT) alt_port=$(ALT_PORT) init_rwnd=$(INIT_RWND) clamp=$(CLAMP_WSIZE)B restore=$(RESTORE_WSIZE)B unclamp_at=$(UNCLAMP_BYTES)B listen_mss=$(LISTEN_MSS) flags=$(FLAGS)"; \
	$(BPFTOOL) map update pinned $(MAP_DIR)/aegis_cfg key hex 00 00 00 00 value hex $$HEX

disable:
	@$(MAKE) set-config FLAGS=1

enable:
	@$(MAKE) set-config FLAGS=0

install-systemd: $(OBJ)
	@test "$$(id -u)" -eq 0 || { echo "error: run with sudo / as root" >&2; exit 1; }
	@BPFTOOL_BIN="$$(command -v $(BPFTOOL) 2>/dev/null || echo /usr/sbin/bpftool)"; \
	install -Dm644 $(OBJ) $(INSTALL_DIR)/$(OBJ); \
	printf '%s\n' \
		'[Unit]' \
		'Description=Leshiy-AEGIS eBPF TCP Window Clamp (sock_ops)' \
		'After=network-pre.target sys-fs-bpf.mount' \
		'Wants=network-pre.target' \
		'Before=leshiy.service' \
		'' \
		'[Service]' \
		'Type=oneshot' \
		'RemainAfterExit=yes' \
		"ExecStartPre=/bin/rm -rf $(PROG_PIN) $(MAP_DIR)" \
		"ExecStartPre=/bin/mkdir -p $(MAP_DIR)" \
		"ExecStart=$$BPFTOOL_BIN prog load $(INSTALL_DIR)/$(OBJ) $(PROG_PIN) type sockops pinmaps $(MAP_DIR)" \
		"ExecStart=$$BPFTOOL_BIN cgroup attach $(CGROUP_V2) sock_ops pinned $(PROG_PIN) multi" \
		"ExecStop=-$$BPFTOOL_BIN cgroup detach $(CGROUP_V2) sock_ops pinned $(PROG_PIN)" \
		"ExecStop=-/bin/rm -rf $(PROG_PIN) $(MAP_DIR)" \
		'' \
		'[Install]' \
		'WantedBy=multi-user.target' \
		> $(UNIT_PATH)
	systemctl daemon-reload
	systemctl enable --now aegis-wsize-desync.service
	@echo "==> Installed and started $(UNIT_PATH)"

clean:
	rm -f $(OBJ)

help:
	@echo "Leshiy-AEGIS eBPF sock_ops targets:"
	@echo "  make                 Build $(OBJ) with clang -O2 -g -target bpf"
	@echo "  make verify          Inspect ELF sections, BTF, and map symbols"
	@echo "  sudo make load       Load $(OBJ) and attach to $(CGROUP_V2)"
	@echo "  sudo make unload     Detach and remove pinned prog/maps"
	@echo "  sudo make status     Show attached sock_ops and dump cfg/stats"
	@echo "  sudo make set-config PORT=443 CLAMP_WSIZE=1280 UNCLAMP_BYTES=2048 LISTEN_MSS=0"
	@echo "  sudo make disable    Temporarily bypass clamping (keeps prog attached)"
	@echo "  sudo make enable     Re-enable clamping"
	@echo "  sudo make install-systemd  Persist automatic loading across reboots"
	@echo "  make clean           Remove compiled $(OBJ)"

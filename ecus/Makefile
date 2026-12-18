CC        := gcc
CFLAGS    := -std=c11 -Wall -Wextra -Werror -O2 -I../transport/include -I.
LDFLAGS   := ../transport/build/libcan_transport.a -lm
BUILD     := build

BINS      := $(BUILD)/engine_ecu $(BUILD)/abs_ecu $(BUILD)/cluster_ecu

.PHONY: all clean

all: $(BINS)

$(BUILD):
	mkdir -p $(BUILD)

../transport/build/libcan_transport.a:
	$(MAKE) -C ../transport

$(BUILD)/engine_ecu: engine_ecu.c crc8_j1850.c crc8_j1850.h ecu_common.h ../transport/build/libcan_transport.a | $(BUILD)
	$(CC) $(CFLAGS) engine_ecu.c crc8_j1850.c $(LDFLAGS) -o $@

$(BUILD)/abs_ecu: abs_ecu.c crc8_j1850.c crc8_j1850.h ecu_common.h ../transport/build/libcan_transport.a | $(BUILD)
	$(CC) $(CFLAGS) abs_ecu.c crc8_j1850.c $(LDFLAGS) -o $@

$(BUILD)/cluster_ecu: cluster_ecu.c crc8_j1850.c crc8_j1850.h ecu_common.h ../transport/build/libcan_transport.a | $(BUILD)
	$(CC) $(CFLAGS) cluster_ecu.c crc8_j1850.c $(LDFLAGS) -o $@

clean:
	rm -rf $(BUILD)

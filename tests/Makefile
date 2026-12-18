CC       := gcc
CFLAGS   := -std=c11 -Wall -Wextra -Werror -O2
TRANS_DIR := ../transport
ECUS_DIR  := ../ecus

.PHONY: all clean

all: test_transport test_crc8

test_transport: test_transport.c $(TRANS_DIR)/build/libcan_transport.a
	$(CC) $(CFLAGS) -I$(TRANS_DIR)/include $< $(TRANS_DIR)/build/libcan_transport.a -o $@

test_crc8: test_crc8.c $(ECUS_DIR)/crc8_j1850.c $(ECUS_DIR)/crc8_j1850.h
	$(CC) $(CFLAGS) -I$(ECUS_DIR) $< $(ECUS_DIR)/crc8_j1850.c -o $@

clean:
	rm -f test_transport test_crc8

CC      := gcc
AR      := ar
CFLAGS  := -std=c11 -Wall -Wextra -Werror -O2 -Iinclude
BUILD   := build
LIB     := $(BUILD)/libcan_transport.a

SRCS    := src/can_transport.c src/can_transport_socketcan.c src/can_transport_udp.c
OBJS    := $(patsubst src/%.c,$(BUILD)/%.o,$(SRCS))

.PHONY: all clean

all: $(LIB)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.c include/can_transport.h src/can_transport_internal.h | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(OBJS) | $(BUILD)
	$(AR) rcs $@ $(OBJS)

clean:
	rm -rf $(BUILD)

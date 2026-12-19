PYTEST := $(if $(wildcard .venv/bin/pytest),.venv/bin/pytest,pytest)

.PHONY: all test clean

all:
	$(MAKE) -C transport
	$(MAKE) -C ecus
	$(MAKE) -C tests

test: all
	./tests/test_crc8
	./tests/test_transport vcan0
	$(PYTEST) -q

clean:
	$(MAKE) -C tests clean
	$(MAKE) -C ecus clean
	$(MAKE) -C transport clean

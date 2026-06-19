# Build the FreeRTOS test binaries used to validate FreeRTOSScript.java.
# Requires: gcc

CC      = gcc
CFLAGS  = -O1 -g
STRIP   = strip

.PHONY: all clean

all: freertos_hard freertos_hard_stripped

freertos_lib.o: freertos_lib.c
	$(CC) $(CFLAGS) -c $< -o $@

freertos_app.o: freertos_app.c
	$(CC) $(CFLAGS) -c $< -o $@

freertos_hard: freertos_app.o freertos_lib.o
	$(CC) $(CFLAGS) -o $@ $^

freertos_hard_stripped: freertos_hard
	cp $< $@
	$(STRIP) $@

clean:
	rm -f *.o freertos_hard freertos_hard_stripped

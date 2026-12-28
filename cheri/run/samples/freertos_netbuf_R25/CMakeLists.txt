cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(freertos_netbuf_R25)
# heap_4.c is the unmodified file of the CHERI branch of FreeRTOS-Kernel, mounted read-only at /freertos
target_include_directories(app PRIVATE src/shim)
target_sources(app PRIVATE src/main.c /freertos/FreeRTOS-Kernel/portable/MemMang/heap_4.c)

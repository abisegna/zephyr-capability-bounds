cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(adv_orig_tls_R27)
# One crafted case per boot: -DCRAFT=1, 2 or 3 (see NOTES.md).
if(DEFINED CRAFT)
  target_compile_definitions(app PRIVATE CRAFT=${CRAFT})
endif()
target_sources(app PRIVATE src/main.c)

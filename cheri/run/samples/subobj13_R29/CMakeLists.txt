cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(subobj13_R29)
target_sources(app PRIVATE src/main.c)
# SUBOBJ is one of: conservative (the default of the compiler), subobject-safe, aggressive, very-aggressive.
if(DEFINED ENV{SUBOBJ})
  target_compile_options(app PRIVATE -Xclang -cheri-bounds=$ENV{SUBOBJ})
endif()

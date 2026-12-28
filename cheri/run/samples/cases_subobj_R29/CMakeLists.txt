cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(cases_subobj_R29)
target_sources(app PRIVATE src/main.c $ENV{ZEPHYR_BASE}/subsys/bluetooth/controller/util/mem.c)
target_include_directories(app PRIVATE $ENV{ZEPHYR_BASE}/subsys/bluetooth/controller)
# R29: the statements of cases_R9, unchanged, compiled with the opt-in sub-object bounds of CHERI LLVM.
# SUBOBJ is one of: conservative (the default of the compiler), subobject-safe, aggressive, very-aggressive.
if(DEFINED ENV{SUBOBJ})
  target_compile_options(app PRIVATE -Xclang -cheri-bounds=$ENV{SUBOBJ})
endif()

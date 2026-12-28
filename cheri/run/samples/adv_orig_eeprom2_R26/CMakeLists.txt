cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(adv_orig_eeprom2_R26)
target_sources(app PRIVATE src/main.c)

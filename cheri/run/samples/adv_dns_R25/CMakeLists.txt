cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(adv_dns_R25)
# dns_pack.c is the unmodified file of the source tree of the port
target_include_directories(app PRIVATE ${ZEPHYR_BASE}/subsys/net/lib/dns)
target_sources(app PRIVATE src/main.c ${ZEPHYR_BASE}/subsys/net/lib/dns/dns_pack.c)

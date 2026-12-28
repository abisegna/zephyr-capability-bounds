cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(adv_orig_ws_R27)
# The HTTP server's WebSocket support selects mbedTLS, a west module that is not cloned in the build environment
# (run/env_manifest_R12.log). The one source file of the port that holds the function is compiled into the test program,
# unmodified, with the configuration values its headers use. src/include holds a declaration of mbedtls_sha1().
target_include_directories(app PRIVATE src/include ${ZEPHYR_BASE}/subsys/net/lib/http)
target_compile_definitions(app PRIVATE
  CONFIG_WEBSOCKET=1
  CONFIG_HTTP_SERVER=1
  CONFIG_NET_HTTP_SERVER_LOG_LEVEL=0
  CONFIG_HTTP_SERVER_CLIENT_BUFFER_SIZE=256
  CONFIG_HTTP_SERVER_MAX_STREAMS=10
  CONFIG_HTTP_SERVER_MAX_CONTENT_TYPE_LENGTH=64
  CONFIG_HTTP_SERVER_MAX_URL_LENGTH=256
  CONFIG_HTTP_SERVER_MAX_HEADER_LEN=32
  CONFIG_HTTP_SERVER_HUFFMAN_DECODE_BUFFER_SIZE=256)
target_sources(app PRIVATE src/main.c ${ZEPHYR_BASE}/subsys/net/lib/http/http_server_ws.c)

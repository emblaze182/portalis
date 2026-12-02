# The following lines of boilerplate have to be in your project's
# CMakeLists in this exact order for cmake to work correctly
cmake_minimum_required(VERSION 3.16)

add_compile_options(-Wno-maybe-uninitialized)

# Hardware setup: boards/<setup>/sdkconfig.defaults on top of
# the common sdkconfig.defaults. p4-nano builds in build/ with sdkconfig as
# before; another setup in its own directory and sdkconfig file:
#   idf.py -B build-p4-eth -D BOARD=p4-eth build
set(BOARD "p4-nano" CACHE STRING "Hardware setup, a directory under boards/")
if(NOT EXISTS "${CMAKE_CURRENT_LIST_DIR}/boards/${BOARD}/sdkconfig.defaults")
    message(FATAL_ERROR "unknown setup BOARD=${BOARD}: no boards/${BOARD}/sdkconfig.defaults")
endif()
set(SDKCONFIG_DEFAULTS "sdkconfig.defaults;boards/${BOARD}/sdkconfig.defaults")
if(NOT BOARD STREQUAL "p4-nano")
    set(SDKCONFIG "${CMAKE_CURRENT_LIST_DIR}/sdkconfig.${BOARD}")
endif()
# Settings for the local network (test server addresses) live in
# sdkconfig.defaults.local, which is not part of the repository.
# -D SITE=server builds for the internet server instead: its
# addresses from local/server/sdkconfig.defaults, in sdkconfig.<setup>.server
# and a build directory of its own, so the two never mix:
#   idf.py -B build-p4-eth-server -D BOARD=p4-eth -D SITE=server build
# (tools/server/fw-build.sh does it.)
set(SITE "" CACHE STRING "Empty: the local network. server: local/server/sdkconfig.defaults")
if(SITE)
    if(NOT EXISTS "${CMAKE_CURRENT_LIST_DIR}/local/${SITE}/sdkconfig.defaults")
        message(FATAL_ERROR "SITE=${SITE}: no local/${SITE}/sdkconfig.defaults")
    endif()
    list(APPEND SDKCONFIG_DEFAULTS "local/${SITE}/sdkconfig.defaults")
    set(SDKCONFIG "${CMAKE_CURRENT_LIST_DIR}/sdkconfig.${BOARD}.${SITE}")
elseif(EXISTS "${CMAKE_CURRENT_LIST_DIR}/sdkconfig.defaults.local")
    list(APPEND SDKCONFIG_DEFAULTS "sdkconfig.defaults.local")
endif()

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(portalis)

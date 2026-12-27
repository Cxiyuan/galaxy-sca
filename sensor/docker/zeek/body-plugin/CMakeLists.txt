# Galaxy SCA Zeek body plugin (M1).
#
# Built in the Dockerfile's body-plugin-builder stage against the installed
# zeek/zeek:9.0.2 headers, then copied into the final image's plugin directory.
#
# zeek_add_plugin() compiles src/body.bif with the installed bifcl and emits
# lib/bif/__load__.zeek plus the generated declarations inside the plugin
# package.  The Zeek site script (scripts/galaxy-body.zeek) is NOT installed by
# this package; it ships via the image's site directory and is @load'ed from
# sensor.zeek.

cmake_minimum_required(VERSION 3.15 FATAL_ERROR)

project(GalaxyBodyPlugin CXX)

# Locate the installed Zeek CMake modules without relying on the caller's
# CMAKE_MODULE_PATH.  The official image installs zeek-config and
# share/zeek/cmake (ZeekPlugin.cmake, ZeekPluginBootstrap.cmake, ...).
find_program(ZEEK_CONFIG NAMES zeek-config HINTS /usr/local/zeek/bin)
if (NOT ZEEK_CONFIG)
    message(FATAL_ERROR "zeek-config not found; the Zeek image lacks development files")
endif ()

execute_process(
    COMMAND "${ZEEK_CONFIG}" --cmake_dir
    OUTPUT_VARIABLE ZEEK_CMAKE_MODULE_DIR
    OUTPUT_STRIP_TRAILING_WHITESPACE)
if (NOT ZEEK_CMAKE_MODULE_DIR)
    message(FATAL_ERROR "zeek-config --cmake_dir returned an empty path")
endif ()
list(APPEND CMAKE_MODULE_PATH "${ZEEK_CMAKE_MODULE_DIR}")

include(ZeekPlugin)

zeek_add_plugin(
    Galaxy Body
    SOURCES
        src/Plugin.cc
        src/BodyWriter.cc
        src/BodyPump.cc
    BIFS
        src/body.bif
    SCRIPT_FILES
        scripts/__load__.zeek)

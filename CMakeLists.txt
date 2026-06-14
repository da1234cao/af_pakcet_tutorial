cmake_minimum_required(VERSION 3.16)
project(af_packet_tutorial CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
add_compile_options(-O2 -Wall -Wextra)

# libtins: packet parsing and crafting (except example 01, which parses by hand
# as a teaching baseline).
# Install: sudo apt install -y libtins-dev
find_library(TINS_LIB tins REQUIRED)
find_path(TINS_INCLUDE_DIR tins/tins.h REQUIRED)

find_package(Threads REQUIRED)

# 01 parses entirely by hand; no libtins dependency.
add_executable(01_raw_sniffer src/01_raw_sniffer.cpp)

# 02/03/04 use libtins for parsing or crafting.
foreach(name 02_raw_sender 03_mmap_rx_v3 04_mmap_tx)
  add_executable(${name} src/${name}.cpp)
  target_include_directories(${name} PRIVATE ${TINS_INCLUDE_DIR})
  target_link_libraries(${name} PRIVATE ${TINS_LIB})
endforeach()

# 05 fanout uses libtins for parsing plus the threads library.
add_executable(05_fanout src/05_fanout.cpp)
target_include_directories(05_fanout PRIVATE ${TINS_INCLUDE_DIR})
target_link_libraries(05_fanout PRIVATE ${TINS_LIB} Threads::Threads)

# 06 forwarder moves raw bytes; no libtins, just the threads library.
add_executable(06_l2_forward src/06_l2_forward.cpp)
target_link_libraries(06_l2_forward PRIVATE Threads::Threads)

cmake_minimum_required(VERSION 3.10.2)
project(dumper_fix)

# Set C++ standard
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Set compiler flags
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra -O2 -fPIE")
set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra -O2 -fPIE")

# Set linker flags for PIE executable
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -pie")

# Find all source files
set(SOURCES
    dumper_fix.cpp
)

# Create executable
add_executable(dumper_fix ${SOURCES})

# Set target properties for Android
target_link_libraries(dumper_fix)

# Installation
install(TARGETS dumper_fix DESTINATION bin)

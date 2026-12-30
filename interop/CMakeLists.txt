cmake_minimum_required(VERSION 3.20)
project(moon_fhe_interop CXX)

# Must match the version pinned in THIRD_PARTY_NOTICES.md.
find_package(SEAL 4.7.3 EXACT REQUIRED)

add_executable(seal_tool seal_tool.cpp)
target_link_libraries(seal_tool PRIVATE SEAL::seal)

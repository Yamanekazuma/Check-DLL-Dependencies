cmake_minimum_required(VERSION "3.20")
project("CheckDllDependencies" VERSION 1.0.0 LANGUAGES CXX)

FILE(GLOB SRCS "./src/*.cpp")
FILE(GLOB INCLUDES "./include/*.hpp" "./include/utils/*.hpp")
add_executable("CheckDllDependencies" ${SRCS} ${INCLUDES})

target_compile_features("CheckDllDependencies" PRIVATE cxx_std_20)

target_include_directories("CheckDllDependencies" PRIVATE "./include/")

target_compile_definitions("CheckDllDependencies" PRIVATE
  "_PEPARSE_WINDOWS_CONFLICTS"
)

target_compile_options("CheckDllDependencies" PRIVATE
  "-Wall"
  "-Wextra"
  "-Werror"
  "-finput-charset=UTF-8"
  "-fexec-charset=UTF-8"
  "-municode"
  $<$<CONFIG:Debug>:-Og -g>
  $<$<CONFIG:Release>:-O3 -ftree-vectorize -fomit-frame-pointer>
)

include(FetchContent)

FetchContent_Declare(
  argparse
  GIT_REPOSITORY https://github.com/p-ranav/argparse.git
  TAG v3.2
)
FetchContent_MakeAvailable(argparse)

FetchContent_Declare(
  sapisresolver
  GIT_REPOSITORY https://github.com/Yamanekazuma/SAPIS-Resolver.git
  GIT_TAG v1.1.1
)
FetchContent_MakeAvailable(sapisresolver)

target_link_libraries(CheckDllDependencies argparse)
target_link_libraries(CheckDllDependencies sapisresolver)

FetchContent_Declare(
  libpeio
  GIT_REPOSITORY https://github.com/Yamanekazuma/libpeio.git
  GIT_TAG main
)
FetchContent_MakeAvailable(libpeio)

target_link_libraries(CheckDllDependencies libpeio)

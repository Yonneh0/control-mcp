cmake_minimum_required(VERSION 3.24)
project(ps-sshd CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Vendored deps come from vcpkg (see fetch-deps.ps1). Configure with:
#   cmake -B build -DCMAKE_TOOLCHAIN_FILE=vendor/vcpkg/scripts/buildsystems/vcpkg.cmake -DVCPKG_TARGET_TRIPLET=x64-windows-static
find_package(libssh CONFIG REQUIRED)
find_package(OpenSSL REQUIRED)

add_library(ps-sshd-core STATIC
    src/util.cpp
    src/config.cpp
    src/authz.cpp
    src/bridge.cpp
    src/audit.cpp
    src/sftp_path.cpp
    src/sftp_ops.cpp
)
target_include_directories(ps-sshd-core PUBLIC src)
target_link_libraries(ps-sshd-core PUBLIC ssh OpenSSL::Crypto OpenSSL::SSL shell32 advapi32)
target_compile_definitions(ps-sshd-core PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE)

add_executable(ps-sshd
    src/main.cpp
    src/server.cpp
    src/install.cpp
)
# libssh was built with WITH_SERVER=ON (sftp server APIs are compiled in);
# define it here so <libssh/sftp.h> declares sftp_server_new/free etc.
target_compile_definitions(ps-sshd PRIVATE WITH_SERVER)
target_link_libraries(ps-sshd PRIVATE ps-sshd-core user32 shell32 advapi32 dbghelp)

enable_testing()
add_executable(ps-sshd-tests tests/test_main.cpp)
target_link_libraries(ps-sshd-tests PRIVATE ps-sshd-core)
add_test(NAME unit COMMAND ps-sshd-tests)

add_executable(bridge-shell-test tests/bridge_shell_test.cpp)
target_link_libraries(bridge-shell-test PRIVATE ps-sshd-core)
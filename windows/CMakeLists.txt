cmake_minimum_required(VERSION 3.20)
project(WRSWindows CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
  add_compile_options(/utf-8 /W3 /EHsc)
endif()

add_compile_definitions(UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)

# Build version header: release from <repo>/windows/__version__ (V1.x) + git short hash.
# Generated at configure time (so IDEs see it) and refreshed on every build so the
# commit hash follows HEAD; the header is only rewritten when its content changes.
set(WRS_REPO_ROOT ${CMAKE_CURRENT_SOURCE_DIR}/..)
set(WRS_VERSION_DIR ${CMAKE_BINARY_DIR}/generated)
set(WRS_VERSION_HEADER ${WRS_VERSION_DIR}/wrs_version_gen.h)
set(WRS_VERSION_CMD ${CMAKE_COMMAND}
  -DWRS_ROOT=${WRS_REPO_ROOT} -DWRS_OUT=${WRS_VERSION_HEADER}
  -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/version.cmake)
file(MAKE_DIRECTORY ${WRS_VERSION_DIR})
execute_process(COMMAND ${WRS_VERSION_CMD})
add_custom_target(wrs_version
  COMMAND ${WRS_VERSION_CMD}
  BYPRODUCTS ${WRS_VERSION_HEADER}
  COMMENT "Refreshing wrs_version_gen.h"
  VERBATIM
)

add_library(wrs_common STATIC
  common/wrs_util.cpp
  common/wrs_json.cpp
  common/wrs_hook.cpp
  common/wrs_config.cpp
  common/wrs_crypto.cpp
  common/wrs_http.cpp
  common/wrs_version.cpp
)
add_dependencies(wrs_common wrs_version)
target_include_directories(wrs_common PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/common
  ${CMAKE_CURRENT_SOURCE_DIR}/shared
  ${WRS_VERSION_DIR}
)

# OpenSSL (libcrypto + libssl) for CSR/certificate generation and the mTLS listener.
set(OPENSSL_ROOT "C:/Program Files/OpenSSL-Win64")
if(EXISTS "${OPENSSL_ROOT}/include/openssl/evp.h")
  target_include_directories(wrs_common PUBLIC ${OPENSSL_ROOT}/include)
  target_link_libraries(wrs_common PUBLIC
    ${OPENSSL_ROOT}/lib/VC/x64/MD/libcrypto.lib
    ${OPENSSL_ROOT}/lib/VC/x64/MD/libssl.lib)
endif()

target_link_libraries(wrs_common PUBLIC
  crypt32 bcrypt ncrypt winhttp ws2_32 secur32 advapi32 ole32 oleaut32 comsuppw
)

add_executable(WRSHostService
  service/main.cpp
  service/rdp_identity.cpp
  service/wrs_service.cpp
  service/listener.cpp
  service/host_update.cpp
  service/pipe_server.cpp
  service/user_session.cpp
)
target_link_libraries(WRSHostService PRIVATE wrs_common wtsapi32 wbemuuid userenv)

# Embed the signed worker so registration can install/repair it even if the
# loose .ps1 was omitted when copying the release to the target machine.
set(worker_dir "${CMAKE_CURRENT_BINARY_DIR}/worker")
file(MAKE_DIRECTORY "${worker_dir}")
set(worker_script "${worker_dir}/Update-WRS.ps1")
set(worker_rc "${worker_dir}/worker.rc")
file(WRITE "${worker_dir}/worker.rc.in" "256 RCDATA \"${worker_script}\"\n")
add_custom_command(
  OUTPUT "${worker_rc}" "${worker_script}"
  COMMAND ${CMAKE_COMMAND} -E copy "${CMAKE_CURRENT_SOURCE_DIR}/scripts/Update-WRS.ps1" "${worker_script}"
  COMMAND powershell -NoProfile -ExecutionPolicy Bypass
    -File "${CMAKE_CURRENT_SOURCE_DIR}/scripts/sign.ps1" -Files "${worker_script}"
  COMMAND ${CMAKE_COMMAND} -E copy "${worker_dir}/worker.rc.in" "${worker_rc}"
  DEPENDS scripts/Update-WRS.ps1 scripts/sign.ps1 "${worker_dir}/worker.rc.in"
  VERBATIM
)
add_executable(WRSHostManager WIN32
  "${worker_rc}"
  gui/hook_sign.cpp
  gui/main.cpp
  gui/install.cpp
  gui/manager.cpp
  gui/updater.cpp
  gui/resources.rc
)
target_link_libraries(WRSHostManager PRIVATE wrs_common comctl32 shell32 comdlg32)

add_executable(enroll_demo tools/enroll_demo.cpp)
target_link_libraries(enroll_demo PRIVATE wrs_common)

# Standalone Schannel server handshake demo (debugging the reverse listener).
add_executable(tls_demo tools/tls_demo.cpp)
target_link_libraries(tls_demo PRIVATE ws2_32 crypt32 secur32)

# Standalone OpenSSL server handshake demo.
add_executable(tls_demo_ssl tools/tls_demo_ssl.cpp)
target_include_directories(tls_demo_ssl PRIVATE ${OPENSSL_ROOT}/include)
target_link_libraries(tls_demo_ssl PRIVATE ws2_32
  ${OPENSSL_ROOT}/lib/VC/x64/MD/libssl.lib
  ${OPENSSL_ROOT}/lib/VC/x64/MD/libcrypto.lib)

# Standalone login test (LsaLogonUser with a KerbInteractiveLogon blob).
add_executable(login_demo tools/login_demo.cpp)
target_link_libraries(login_demo PRIVATE secur32 advapi32)

# Hook 运行环境诊断：打印交互会话与「能否拿到提权令牌」（排查 Hook 无法运行）。
add_executable(hook_session_probe tools/hook_session_probe.cpp service/user_session.cpp)
target_include_directories(hook_session_probe PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/service)
target_link_libraries(hook_session_probe PRIVATE wtsapi32 userenv)

# Credential provider (auto-login) COM DLL. Deliberately minimal: no OpenSSL/common
# dependencies, since it is loaded by LogonUI.exe.
add_library(WRSProvider SHARED
  credential-provider/dllmain.cpp
  credential-provider/provider.cpp
  credential-provider/credential.cpp
  credential-provider/pipe_client.cpp
  credential-provider/WRSProvider.def
)
target_include_directories(WRSProvider PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/common
  ${CMAKE_CURRENT_SOURCE_DIR}/shared
  ${CMAKE_CURRENT_SOURCE_DIR}/credential-provider
)
target_link_libraries(WRSProvider PRIVATE crypt32 credui advapi32 ole32)

# Copy libcrypto DLL next to every executable.
foreach(tgt WRSHostService WRSHostManager enroll_demo)
  add_custom_command(TARGET ${tgt} POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "${OPENSSL_ROOT}/bin/libcrypto-3-x64.dll"
      "$<TARGET_FILE_DIR:${tgt}>"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "${OPENSSL_ROOT}/bin/libssl-3-x64.dll"
      "$<TARGET_FILE_DIR:${tgt}>"
  )
endforeach()

# Code signing (self-signed test cert; run scripts/sign.ps1 -Setup once as admin).
# Runs after every build and signs the distributable binaries; skips if no cert yet.
foreach(tgt WRSHostService WRSHostManager WRSProvider)
  add_dependencies(${tgt} wrs_version)
  add_custom_command(TARGET ${tgt} POST_BUILD
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
      -File "${CMAKE_CURRENT_SOURCE_DIR}/scripts/sign.ps1"
      -Files "$<TARGET_FILE:${tgt}>"
    COMMAND ${CMAKE_COMMAND} "-DHEADER=${WRS_VERSION_HEADER}" "-DBINARY=$<TARGET_FILE:${tgt}>"
      -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/versioned-copy.cmake"
    COMMENT "Signing ${tgt}"
  )
endforeach()

# Copy the code-signing public cert next to the GUI so the installer can import it
# into each target machine's trusted stores.
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/certs/wrs-codesign.cer")
  add_custom_command(TARGET WRSHostManager POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "${CMAKE_CURRENT_SOURCE_DIR}/certs/wrs-codesign.cer"
      "$<TARGET_FILE_DIR:WRSHostManager>"
    COMMENT "Copying wrs-codesign.cer"
  )
endif()

add_executable(hook_sign_test EXCLUDE_FROM_ALL tools/hook_sign_test.cpp)
target_link_libraries(hook_sign_test PRIVATE wrs_common)

cmake_minimum_required(VERSION 3.20)
project(WRSWindows CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
  add_compile_options(/utf-8 /W3 /EHsc)
endif()

add_compile_definitions(UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)

add_library(wrs_common STATIC
  common/wrs_util.cpp
  common/wrs_json.cpp
  common/wrs_hook.cpp
  common/wrs_config.cpp
  common/wrs_crypto.cpp
  common/wrs_http.cpp
)
target_include_directories(wrs_common PUBLIC
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/common
  ${CMAKE_CURRENT_SOURCE_DIR}/shared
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
  service/pipe_server.cpp
)
target_link_libraries(WRSHostService PRIVATE wrs_common wtsapi32 wbemuuid)

add_executable(WRSHostManager WIN32
  gui/main.cpp
  gui/manager.cpp
  gui/resources.rc
)
target_link_libraries(WRSHostManager PRIVATE wrs_common comctl32)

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
  add_custom_command(TARGET ${tgt} POST_BUILD
    COMMAND powershell -NoProfile -ExecutionPolicy Bypass
      -File "${CMAKE_CURRENT_SOURCE_DIR}/scripts/sign.ps1"
      -Files "$<TARGET_FILE:${tgt}>"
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

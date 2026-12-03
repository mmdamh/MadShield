# Included from the pinned OpenVPN 3 core's top-level CMakeLists.txt.
# OpenVPN's own add_core_dependencies() configures Asio, LZ4, fmt and TLS.
if (NOT ANDROID)
    message(FATAL_ERROR "MadShield OpenVPN JNI target must be cross-compiled for Android")
endif()

set(MADSHIELD_APP_CPP "$ENV{MADSHIELD_APP_CPP}" CACHE PATH "MadShield JNI source directory")
if (NOT EXISTS "${MADSHIELD_APP_CPP}/openvpn3_jni.cpp")
    message(FATAL_ERROR "MADSHIELD_APP_CPP must point at app/src/main/cpp")
endif()

add_library(madshield_openvpn_xkey STATIC
    ${CMAKE_SOURCE_DIR}/openvpn/openssl/xkey/xkey_helper.c
    ${CMAKE_SOURCE_DIR}/openvpn/openssl/xkey/xkey_provider.c
)
target_compile_definitions(madshield_openvpn_xkey INTERFACE ENABLE_EXTERNAL_PKI)
add_ssl_library(madshield_openvpn_xkey)

add_library(madshield_openvpn SHARED
    ${CMAKE_SOURCE_DIR}/client/ovpncli.cpp
    ${MADSHIELD_APP_CPP}/openvpn3_jni.cpp
)
target_include_directories(madshield_openvpn PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/client
)
target_link_libraries(madshield_openvpn PRIVATE madshield_openvpn_xkey log android)
add_core_dependencies(madshield_openvpn)

set_target_properties(madshield_openvpn PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED YES
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN YES
)
target_link_options(madshield_openvpn PRIVATE
    "-Wl,--no-undefined"
    "-Wl,-z,max-page-size=16384"
)

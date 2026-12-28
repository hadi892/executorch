cmake_minimum_required(VERSION 3.22.1)
project(cdsp_session_probe C)

add_library(cdsp_session_probe SHARED probe.c)

target_compile_features(cdsp_session_probe PRIVATE c_std_11)
target_compile_options(cdsp_session_probe PRIVATE
    -Wall -Wextra -Werror
    -fvisibility=hidden
)

target_link_libraries(cdsp_session_probe
    android
    log
    dl
)

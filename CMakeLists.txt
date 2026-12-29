cmake_minimum_required(VERSION 3.22)
project(westward3_recomp C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(WW_GEN_DIR "${CMAKE_CURRENT_SOURCE_DIR}/generated" CACHE PATH
    "Directory produced by tools/ww3_lift.py")
set(WW_ASSETS "" CACHE PATH "Retail Westward III directory (host tests only)")
set(WW_FREELEVELS "" CACHE PATH "Optional official Westward III free Sandbox levels directory")

file(GLOB WW_LIFTED_SRCS "${WW_GEN_DIR}/exe/recomp_*.c")
list(SORT WW_LIFTED_SRCS)

if(NOT WW_LIFTED_SRCS)
    message(FATAL_ERROR
        "No lifted code in ${WW_GEN_DIR}/exe.\n"
        "Generate it first:\n"
        "  python3 tools/verify_assets.py --dir \"<retail dir>\"\n"
        "  python3 tools/unpack_pec2.py \"<retail dir>/Westward_III .exe\" -o work/Westward_III_unpacked.exe\n"
        "  python3 tools/ww3_lift.py work/Westward_III_unpacked.exe -o generated --retail-dir \"<retail dir>\"")
endif()

set(WW_RUNTIME_SRCS
    runtime/ww3_dispatch.c
    runtime/ww3_modules.c
    runtime/ww3_vfs.c
    runtime/ww3_win32_core.c
    runtime/ww3_win32_ext.c
    runtime/ww3_gdi.c
    runtime/ww3_gl.c
    runtime/ww3_al.c
    runtime/ww3_simd.c
    runtime/ww3_hooks.c
)

# Lifted x86 is aliasing-hostile by construction; never relax -fno-strict-aliasing.
set(WW_OPT_LEVEL "-O3" CACHE STRING "Compiler optimization level for ww3_lifted and ww3_runtime")

set(WW_COMMON_CFLAGS
    ${WW_OPT_LEVEL}
    -fno-strict-aliasing
    -fomit-frame-pointer
    -fno-math-errno
    -fno-trapping-math
    -Wno-unused-variable
    -Wno-unused-label
    -Wno-unused-function
    -Wno-unused-but-set-variable
)

# Separate lifted translation units from runtime shims so runtime edits relink in seconds
add_library(ww3_runtime STATIC ${WW_RUNTIME_SRCS})
target_include_directories(ww3_runtime PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/runtime"
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party"
    "${WW_GEN_DIR}"
    "${WW_GEN_DIR}/exe")
target_compile_options(ww3_runtime PRIVATE ${WW_COMMON_CFLAGS})

add_library(ww3_lifted STATIC ${WW_LIFTED_SRCS})
target_include_directories(ww3_lifted PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/runtime"
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party"
    "${WW_GEN_DIR}"
    "${WW_GEN_DIR}/exe")
target_compile_options(ww3_lifted PRIVATE ${WW_COMMON_CFLAGS})
set_target_properties(ww3_lifted PROPERTIES LINK_INTERFACE_MULTIPLICITY 2)

add_library(ww3_core INTERFACE)
target_link_libraries(ww3_core INTERFACE "-Wl,--start-group" ww3_lifted ww3_runtime "-Wl,--end-group")

option(WW_BUILD_ANDROID_APK "Build Android JNI shared library" OFF)

if(WW_BUILD_ANDROID_APK OR CMAKE_ANDROID_NDK)
    target_compile_definitions(ww3_runtime PUBLIC WW_ANDROID_APP=1)
    target_compile_definitions(ww3_lifted  PUBLIC WW_ANDROID_APP=1)

    set(NOX11 ON CACHE BOOL "" FORCE)
    set(NOEGL ON CACHE BOOL "" FORCE)
    set(STATICLIB ON CACHE BOOL "" FORCE)
    set(NO_INIT_CONSTRUCTOR ON CACHE BOOL "" FORCE)
    set(GL4ES_COMPILE_FOR_USE_IN_SHARED_LIBRARY ON CACHE BOOL "" FORCE)
    set(USE_CLOCK ON CACHE BOOL "" FORCE)

    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/gl4es/CMakeLists.txt")
        set(WW3_GL4ES_SRC "${CMAKE_CURRENT_SOURCE_DIR}/third_party/gl4es")
        add_subdirectory("${WW3_GL4ES_SRC}" "${CMAKE_BINARY_DIR}/gl4es")
    else()
        include(FetchContent)
        FetchContent_Declare(gl4es
            GIT_REPOSITORY https://github.com/ptitSeb/gl4es.git
            GIT_TAG        v1.1.6
            GIT_SHALLOW    TRUE
        )
        FetchContent_MakeAvailable(gl4es)
        set(WW3_GL4ES_SRC "${gl4es_SOURCE_DIR}")
    endif()

    target_include_directories(ww3_runtime PUBLIC "${WW3_GL4ES_SRC}/include")
    target_compile_options(GL PRIVATE -O3 -ffast-math -fno-math-errno -flto=thin)
    target_compile_options(ww3_runtime PRIVATE -flto=thin)
    target_compile_options(ww3_lifted  PRIVATE -flto=thin)

    add_library(westward3 SHARED android/app/src/main/cpp/android_main.c)
    target_include_directories(westward3 PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/runtime"
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party"
        "${WW3_GL4ES_SRC}/include"
        "${WW_GEN_DIR}"
        "${WW_GEN_DIR}/exe")
    target_compile_options(westward3 PRIVATE ${WW_COMMON_CFLAGS} -flto=thin)
    target_link_options(westward3 PRIVATE -flto=thin)
    target_link_libraries(westward3 PRIVATE ww3_core GL EGL android log z m dl)
else()
    enable_testing()

    add_executable(ww3_shim_tests tests/shim_tests.c)
    target_link_libraries(ww3_shim_tests PRIVATE ww3_runtime z m dl pthread EGL GL)
    add_test(NAME ww3_shim_tests COMMAND ww3_shim_tests)

    add_executable(ww3_host tests/host.c)
    target_link_libraries(ww3_host PRIVATE ww3_core z m dl pthread EGL GL)
    target_link_options(ww3_host PRIVATE -rdynamic)

    if(WW_ASSETS)
        set(_WW_FL_ARGS "")
        if(WW_FREELEVELS)
            set(_WW_FL_ARGS --freelevels "${WW_FREELEVELS}")
        endif()

        add_test(NAME ww3_boot_and_render
            COMMAND ww3_host --assets "${WW_ASSETS}" ${_WW_FL_ARGS}
                             --image "${WW_GEN_DIR}/exe/image.bin"
                             --save "${CMAKE_BINARY_DIR}/test_saves_boot"
                             --frames 120)

        add_test(NAME ww3_clean_exit
            COMMAND ww3_host --assets "${WW_ASSETS}" ${_WW_FL_ARGS}
                             --image "${WW_GEN_DIR}/exe/image.bin"
                             --save "${CMAKE_BINARY_DIR}/test_saves_exit"
                             --clean-exit
                             --frames 1800)

        add_test(NAME ww3_gameplay_click
            COMMAND ww3_host --assets "${WW_ASSETS}" ${_WW_FL_ARGS}
                             --image "${WW_GEN_DIR}/exe/image.bin"
                             --save "${CMAKE_BINARY_DIR}/test_saves_click"
                             --click-new
                             --frames 3000)

        add_test(NAME ww3_widescreen_toggle
            COMMAND ww3_host --assets "${WW_ASSETS}" ${_WW_FL_ARGS}
                             --image "${WW_GEN_DIR}/exe/image.bin"
                             --save "${CMAKE_BINARY_DIR}/test_saves_wide"
                             --wide 1366
                             --frames 3000)
    endif()
endif()

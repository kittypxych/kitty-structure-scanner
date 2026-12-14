cmake_minimum_required(VERSION 3.20)
project(KittyStructureScanner LANGUAGES C CXX RC)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

file(GLOB APP_SOURCES CONFIGURE_DEPENDS src/*.cpp src/common/*.cpp)
set(IMGUI_DIR third_party/imgui)
set(IMGUI_SOURCES
    ${IMGUI_DIR}/imgui.cpp ${IMGUI_DIR}/imgui_draw.cpp ${IMGUI_DIR}/imgui_tables.cpp
    ${IMGUI_DIR}/imgui_widgets.cpp ${IMGUI_DIR}/imgui_impl_win32.cpp ${IMGUI_DIR}/imgui_impl_dx11.cpp)

add_executable(KittyStructureScanner WIN32 ${APP_SOURCES} ${IMGUI_SOURCES} third_party/miniz/miniz.c res/app.rc)
target_include_directories(KittyStructureScanner PRIVATE src ${IMGUI_DIR} third_party/miniz)
target_compile_definitions(KittyStructureScanner PRIVATE _WIN32_WINNT=0x0A00 WINVER=0x0A00 NTDDI_VERSION=0x0A000000 UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS)
target_link_libraries(KittyStructureScanner PRIVATE d3d11 d3dcompiler dxgi dwmapi psapi wintrust crypt32 shell32 ole32
    comdlg32 advapi32 wevtapi version uuid cfgmgr32 setupapi bcrypt )

if(MSVC)
    target_compile_options(KittyStructureScanner PRIVATE /utf-8 /W3 /EHsc)
    # the manifest comes from app.rc
    target_link_options(KittyStructureScanner PRIVATE /MANIFEST:NO)
else()
    target_compile_options(KittyStructureScanner PRIVATE -Wall -Wno-unknown-pragmas -Wno-missing-field-initializers)
    target_link_options(KittyStructureScanner PRIVATE -static -static-libgcc -static-libstdc++ -s)
    # the scan runs on its own thread; give the main thread a sane stack too
    target_link_options(KittyStructureScanner PRIVATE -Wl,--stack,8388608)
endif()

if(MINGW)
    # MinGW links its own asInvoker manifest (default-manifest.o). Shadow it with an
    # empty object so the one from app.rc is the only manifest in the exe.
    set(NOMAN ${CMAKE_BINARY_DIR}/noman)
    file(MAKE_DIRECTORY ${NOMAN})
    file(WRITE ${NOMAN}/empty.c "")
    execute_process(COMMAND ${CMAKE_C_COMPILER} -c ${NOMAN}/empty.c -o ${NOMAN}/default-manifest.o)
    target_link_options(KittyStructureScanner PRIVATE -B${NOMAN}/)
endif()

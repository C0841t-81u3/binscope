cmake_minimum_required(VERSION 3.16)
project(binscope LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# --- Core static library ----------------------------------------------------
add_library(binscope_core STATIC src/analyzer.cpp)
target_include_directories(binscope_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(binscope_core PRIVATE -Wall -Wextra)

# --- CLI target -------------------------------------------------------------
add_executable(binscope src/main.cpp)
target_compile_options(binscope PRIVATE -Wall -Wextra)
target_link_libraries(binscope PRIVATE binscope_core)

# --- Tests ------------------------------------------------------------------
enable_testing()
add_executable(binscope_tests tests/test_binscope.cpp)
target_compile_options(binscope_tests PRIVATE -Wall -Wextra)
target_link_libraries(binscope_tests PRIVATE binscope_core)
add_test(NAME binscope_tests COMMAND binscope_tests)

# --- GUI frontend (Dear ImGui + GLFW + OpenGL3) -----------------------------
option(BUILD_GUI "Build the Dear ImGui GUI frontend (binscope-gui)" OFF)

if(BUILD_GUI)
    include(FetchContent)
    FetchContent_Declare(
        imgui
        GIT_REPOSITORY https://github.com/ocornut/imgui.git
        GIT_TAG v1.90.9
    )
    FetchContent_MakeAvailable(imgui)

    find_package(glfw3 REQUIRED)
    find_package(OpenGL REQUIRED)

    add_executable(binscope-gui
        src/gui_main.cpp
        ${imgui_SOURCE_DIR}/imgui.cpp
        ${imgui_SOURCE_DIR}/imgui_draw.cpp
        ${imgui_SOURCE_DIR}/imgui_tables.cpp
        ${imgui_SOURCE_DIR}/imgui_widgets.cpp
        ${imgui_SOURCE_DIR}/backends/imgui_impl_glfw.cpp
        ${imgui_SOURCE_DIR}/backends/imgui_impl_opengl3.cpp
    )
    target_include_directories(binscope-gui PRIVATE
        ${imgui_SOURCE_DIR}
        ${imgui_SOURCE_DIR}/backends
    )
    target_compile_options(binscope-gui PRIVATE -Wall -Wextra)
    target_link_libraries(binscope-gui PRIVATE binscope_core glfw OpenGL::GL)
endif()

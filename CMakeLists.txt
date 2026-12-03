cmake_minimum_required(VERSION 3.16)
project(binscope LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# --- Working CLI target -----------------------------------------------------
add_executable(binscope src/main.cpp)
target_compile_options(binscope PRIVATE -Wall -Wextra)

# --- GUI frontend (Dear ImGui) — not yet implemented ------------------------
# Build with: cmake -DBUILD_GUI=ON ..
# This pulls in Dear ImGui so the GUI target has somewhere to grow from; the
# CLI above is fully functional on its own and does not need this.
option(BUILD_GUI "Fetch Dear ImGui and prepare the GUI frontend target" OFF)

if(BUILD_GUI)
    include(FetchContent)
    FetchContent_Declare(
        imgui
        GIT_REPOSITORY https://github.com/ocornut/imgui.git
        GIT_TAG v1.90.9
    )
    FetchContent_MakeAvailable(imgui)

    find_package(glfw3 QUIET)
    if(NOT glfw3_FOUND)
        message(WARNING "glfw3 not found — install libglfw3-dev to build the GUI target. "
                         "Dear ImGui sources were still fetched to ${imgui_SOURCE_DIR}.")
    endif()

    message(STATUS "Dear ImGui fetched at ${imgui_SOURCE_DIR}.")
    message(STATUS "TODO: add a binscope-gui target (src/gui_main.cpp) backed by GLFW + OpenGL3,")
    message(STATUS "      reusing the ELF/PE parsing logic in src/main.cpp as a library.")
endif()

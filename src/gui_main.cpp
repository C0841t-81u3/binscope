// binscope-gui — Dear ImGui frontend for ELF/PE static analysis (GLFW + OpenGL3)

#include "binscope/analyzer.hpp"

#include "imgui.h"
#include "imgui_impl_glfw.h"
#include "imgui_impl_opengl3.h"
#include <GLFW/glfw3.h>

#include <algorithm>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace {

struct AppState {
    char pathBuf[512] = "";
    std::string statusMsg = "Enter a binary path and click Load (or pass a path on the command line).";
    bool loaded = false;
    std::vector<uint8_t> rawData;
    binscope::BinaryAnalysis analysis;
    std::vector<std::string> strings;
    int minStrLen = 4;
    char strFilter[128] = "";
    char symFilter[128] = "";
};

void loadBinary(AppState& st, const std::string& path) {
    try {
        st.rawData = binscope::readFile(path);
        st.analysis = binscope::analyzeBinary(st.rawData);
        st.strings = binscope::extractStrings(st.rawData, static_cast<size_t>(st.minStrLen));
        st.loaded = true;
        st.statusMsg = "Loaded " + path + " (" + st.analysis.formatName + ", " +
                       std::to_string(st.rawData.size()) + " bytes)";
    } catch (const std::exception& e) {
        st.loaded = false;
        st.statusMsg = std::string("Error: ") + e.what();
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (!glfwInit()) {
        std::cerr << "Failed to initialize GLFW\n";
        return 1;
    }
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 3);
    glfwWindowHint(GLFW_OPENGL_PROFILE, GLFW_OPENGL_CORE_PROFILE);

    GLFWwindow* window = glfwCreateWindow(1280, 800, "binscope — ELF/PE Static Analyzer", nullptr, nullptr);
    if (!window) {
        glfwTerminate();
        return 1;
    }
    glfwMakeContextCurrent(window);
    glfwSwapInterval(1);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGui::StyleColorsDark();
    ImGui_ImplGlfw_InitForOpenGL(window, true);
    ImGui_ImplOpenGL3_Init("#version 330");

    AppState state;
    if (argc > 1) {
        std::strncpy(state.pathBuf, argv[1], sizeof(state.pathBuf) - 1);
        loadBinary(state, argv[1]);
    }

    while (!glfwWindowShouldClose(window)) {
        glfwPollEvents();
        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplGlfw_NewFrame();
        ImGui::NewFrame();

        ImGui::SetNextWindowPos(ImVec2(0, 0));
        ImGui::SetNextWindowSize(ImGui::GetIO().DisplaySize);
        ImGui::Begin("binscope", nullptr,
                     ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse |
                         ImGuiWindowFlags_NoTitleBar);

        ImGui::InputText("Binary Path", state.pathBuf, sizeof(state.pathBuf));
        ImGui::SameLine();
        if (ImGui::Button("Load")) loadBinary(state, state.pathBuf);
        ImGui::TextWrapped("%s", state.statusMsg.c_str());
        ImGui::Separator();

        if (state.loaded && ImGui::BeginTabBar("MainTabs")) {
            if (ImGui::BeginTabItem("Overview")) {
                const auto& a = state.analysis;
                ImGui::Text("Format:      %s (%s endian)", a.formatName.c_str(), a.endianness.c_str());
                ImGui::Text("Type:        %s", a.typeName.c_str());
                ImGui::Text("Machine:     %s", a.machineName.c_str());
                if (!a.subsystem.empty()) ImGui::Text("Subsystem:   %s", a.subsystem.c_str());
                ImGui::Text("Entry Point: 0x%llx", static_cast<unsigned long long>(a.entryPoint));
                ImGui::Text("File Size:   %llu bytes", static_cast<unsigned long long>(a.fileSize));
                ImGui::Text("Entropy:     %.3f / 8.000", a.overallEntropy);
                ImGui::ProgressBar(static_cast<float>(a.overallEntropy / 8.0), ImVec2(260, 0));
                if (!a.warnings.empty()) {
                    ImGui::Spacing();
                    ImGui::TextColored(ImVec4(1.0f, 0.7f, 0.2f, 1.0f), "Warnings:");
                    for (const auto& w : a.warnings) ImGui::BulletText("%s", w.c_str());
                }
                ImGui::EndTabItem();
            }

            if (ImGui::BeginTabItem("Sections & Entropy")) {
                if (ImGui::BeginTable("SectionsTbl", 6,
                                      ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY)) {
                    ImGui::TableSetupColumn("Name");
                    ImGui::TableSetupColumn("Type");
                    ImGui::TableSetupColumn("Flags");
                    ImGui::TableSetupColumn("VirtAddr");
                    ImGui::TableSetupColumn("RawSize");
                    ImGui::TableSetupColumn("Entropy");
                    ImGui::TableHeadersRow();
                    for (const auto& s : state.analysis.sections) {
                        ImGui::TableNextRow();
                        ImGui::TableNextColumn(); ImGui::TextUnformatted(s.name.c_str());
                        ImGui::TableNextColumn(); ImGui::TextUnformatted(s.type.c_str());
                        ImGui::TableNextColumn(); ImGui::TextUnformatted(s.flags.c_str());
                        ImGui::TableNextColumn(); ImGui::Text("0x%llx", static_cast<unsigned long long>(s.virtualAddress));
                        ImGui::TableNextColumn(); ImGui::Text("%llu", static_cast<unsigned long long>(s.rawSize));
                        ImGui::TableNextColumn();
                        if (s.entropy > 7.0) {
                            ImGui::TextColored(ImVec4(1.0f, 0.35f, 0.35f, 1.0f), "%.2f [PACKED?]", s.entropy);
                        } else {
                            ImGui::Text("%.2f", s.entropy);
                        }
                    }
                    ImGui::EndTable();
                }
                ImGui::EndTabItem();
            }

            if (ImGui::BeginTabItem("Imports / Exports / Symbols")) {
                ImGui::InputText("Filter", state.symFilter, sizeof(state.symFilter));
                std::string f = state.symFilter;
                if (!state.analysis.imports.empty() && ImGui::TreeNode("PE Imports")) {
                    for (const auto& imp : state.analysis.imports) {
                        if (ImGui::TreeNode(imp.dllName.c_str())) {
                            for (const auto& fn : imp.functions) {
                                if (f.empty() || fn.find(f) != std::string::npos) ImGui::BulletText("%s", fn.c_str());
                            }
                            ImGui::TreePop();
                        }
                    }
                    ImGui::TreePop();
                }
                if (!state.analysis.exports.empty() && ImGui::TreeNode("PE Exports")) {
                    for (const auto& ex : state.analysis.exports) {
                        if (f.empty() || ex.name.find(f) != std::string::npos) {
                            ImGui::BulletText("[%u] %s @ 0x%x", ex.ordinal, ex.name.c_str(), ex.rva);
                        }
                    }
                    ImGui::TreePop();
                }
                if (!state.analysis.symbols.empty() && ImGui::TreeNode("ELF Symbols")) {
                    for (const auto& sym : state.analysis.symbols) {
                        if (f.empty() || sym.name.find(f) != std::string::npos) {
                            ImGui::BulletText("0x%llx  %-6s %-7s %s",
                                              static_cast<unsigned long long>(sym.address),
                                              sym.bind.c_str(), sym.type.c_str(), sym.name.c_str());
                        }
                    }
                    ImGui::TreePop();
                }
                ImGui::EndTabItem();
            }

            if (ImGui::BeginTabItem("Strings")) {
                if (ImGui::SliderInt("Min Length", &state.minStrLen, 2, 32)) {
                    state.strings = binscope::extractStrings(state.rawData, static_cast<size_t>(state.minStrLen));
                }
                ImGui::InputText("Search Strings", state.strFilter, sizeof(state.strFilter));
                std::string sf = state.strFilter;
                ImGui::BeginChild("StringsScroll", ImVec2(0, 0), true);
                for (const auto& s : state.strings) {
                    if (sf.empty() || s.find(sf) != std::string::npos) ImGui::TextUnformatted(s.c_str());
                }
                ImGui::EndChild();
                ImGui::EndTabItem();
            }
            ImGui::EndTabBar();
        }

        ImGui::End();
        ImGui::Render();
        int w, h;
        glfwGetFramebufferSize(window, &w, &h);
        glViewport(0, 0, w, h);
        glClearColor(0.09f, 0.10f, 0.12f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        glfwSwapBuffers(window);
    }

    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();
    glfwDestroyWindow(window);
    glfwTerminate();
    return 0;
}

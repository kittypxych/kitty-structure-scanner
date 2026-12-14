// Window, theme and shared widgets (Dear ImGui on Direct3D 11).
#pragma once
#include "kitty.h"
#include <imgui.h>

namespace kitty::ui {

struct AppInfo {
    std::wstring windowTitle;
    std::string name;        // "Kitty Event Scanner"
    std::string version;     // "v2.0.0"
    int width = 1280, height = 800;
    int iconResource = 1;
};

// Runs the message loop until the window closes. `frame` draws everything below the title bar.
int run(HINSTANCE inst, const AppInfo& info, const std::function<void()>& frame);
HWND window();
float dpi();

// Theme
namespace col {
constexpr ImU32 Bg = IM_COL32(11, 11, 13, 255);
constexpr ImU32 Panel = IM_COL32(19, 19, 22, 255);
constexpr ImU32 Panel2 = IM_COL32(27, 27, 31, 255);
constexpr ImU32 Line = IM_COL32(52, 22, 26, 255);
constexpr ImU32 Red = IM_COL32(178, 24, 32, 255);
constexpr ImU32 RedHi = IM_COL32(222, 44, 52, 255);
constexpr ImU32 RedDeep = IM_COL32(70, 8, 12, 255);
constexpr ImU32 Text = IM_COL32(236, 236, 240, 255);
constexpr ImU32 Dim = IM_COL32(150, 150, 158, 255);
constexpr ImU32 Faint = IM_COL32(95, 95, 102, 255);
constexpr ImU32 Orange = IM_COL32(255, 140, 40, 255);
constexpr ImU32 Yellow = IM_COL32(240, 200, 80, 255);
constexpr ImU32 Blue = IM_COL32(120, 160, 220, 255);
constexpr ImU32 Green = IM_COL32(76, 195, 138, 255);
}

enum class Font { Body, Bold, Title, Big, Mono, Small };
ImFont* font(Font f);

void drawLogo(ImDrawList* dl, ImVec2 center, float size, ImU32 color = col::Red);
bool button(const char* label, ImVec2 size = ImVec2(0, 0), bool primary = false, bool enabled = true);
void badge(const char* text, ImU32 color, float minWidth = 0);
void sectionLabel(const char* text);
void wrapped(const std::string& s, ImU32 color = col::Text);
void tooltip(const char* text);
void openInExplorer(const std::string& path);
void openUrl(const char* url);
void toast(const std::string& text);   // short message at the bottom of the window

// Shared findings browser.
struct FindingsView {
    std::function<std::string(const Finding&)> label;
    std::function<ImU32(const Finding&)> color;
    std::function<bool(const Finding&)> isRoutine;   // hidden unless "show routine" is ticked
    std::vector<std::string> sevNames;                // index = (int)Sev, shown on filter chips
    std::string emptyText = "Nothing to show yet. Press Scan.";

    void draw(const FindingList& list, ImVec2 size);
    const std::vector<Finding>& current() const { return items_; }

private:
    std::vector<Finding> items_;
    std::vector<int> visible_;
    uint64_t ver_ = ~0ull;
    int selected_ = -1;
    char search_[128] = {};
    std::string lastSearch_;
    bool sevOn_[4] = { true, true, true, true };
    bool showRoutine_ = false;
    bool lastRoutine_ = false;
    bool dirty_ = true;
    void refilter();
    void drawDetail(const Finding& f);
};

} // namespace kitty::ui

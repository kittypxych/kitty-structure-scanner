// Kitty Structure Scanner: window, game picker, scan thread and report export.
#include "common/ui.h"
#include "common/report.h"
#include "scan.h"

#include <shellapi.h>

using namespace kitty;

namespace {

const char* kVersion = "v3.2.0";

FindingList g_list;
ui::FindingsView g_view;
std::atomic<bool> g_running{ false };
std::atomic<bool> g_done{ false };
Time g_scanStarted = 0, g_scanEnded = 0;
std::string g_error;

std::vector<ss::Target> g_targets;
int g_pick = 0;
int g_tab = 0;
bool g_showHelp = false;

ImU32 colorOf(const Finding& f) {
    switch (f.sev) {
    case Sev::Critical: return ui::col::RedHi;
    case Sev::Suspicious: return ui::col::Orange;
    case Sev::Review: return ui::col::Yellow;
    default: return f.score >= 2 ? ui::col::Blue : ui::col::Faint;
    }
}

ImU32 colorOf(ss::V v) {
    switch (v) {
    case ss::V::Strong: return ui::col::RedHi;
    case ss::V::Suspicious: return ui::col::Orange;
    case ss::V::Check: return ui::col::Yellow;
    default: return ui::col::Dim;
    }
}

const char* labelOf(ss::V v) {
    switch (v) {
    case ss::V::Strong: return "STRONG";
    case ss::V::Suspicious: return "SUSPICIOUS";
    case ss::V::Check: return "CHECK";
    default: return "";
    }
}

void refreshTargets() {
    DWORD keep = g_targets.empty() ? 0 : g_targets[std::clamp(g_pick, 0, (int)g_targets.size() - 1)].pid;
    g_targets = ss::findJvms();
    g_pick = 0;
    for (int i = 0; i < (int)g_targets.size(); i++)
        if (g_targets[i].pid == keep) g_pick = i;
}

std::string targetText(const ss::Target& t) {
    std::string s = t.label;
    if (!t.version.empty()) s += " " + t.version;
    s += fmt("  -  %s (PID %lu), started %s", u8(t.name).c_str(), t.pid, ageText(t.started).c_str());
    return s;
}

DWORD WINAPI scanThread(void*) {
    using namespace ss;
    C.cancel = false;
    C.out = &g_list;
    C.blocks.clear();
    C.hidden.clear();
    C.threads.clear();
    C.modRows.clear();
    C.strings.clear();
    C.mods.clear();
    C.regs.clear();
    C.javaHome.clear();
    C.gameDir.clear();
    C.attachListener = false;
    C.agentAtStart = C.lateAgent = C.bootAppend = false;
    C.agentJars.clear();
    C.classPath.clear();
    C.openJars.clear();
    C.setStatus("Opening the game", 0.02f);

    std::string err;
    if (openTarget(err)) {
        scanMemory();
        if (!C.cancel) scanThreads();
        if (!C.cancel) scanModules();
        if (!C.cancel) reportMemory();
        if (!C.cancel) scanLaunch();
        if (!C.cancel) scanJars();
        if (!C.cancel) scanClasses();
        if (!C.cancel) scanOpeners();
        if (!C.cancel) scanStrings();
        DWORD code = 0;
        if (GetExitCodeProcess(C.h, &code) && code != STILL_ACTIVE)
            put(mk("Scan", V::Check, 3, "The game closed during the scan",
                   "Results are from before it closed and may be incomplete. Closing the game during an SS removes everything in its memory; "
                   "ask why it was closed."));
    } else {
        g_error = err;
    }
    closeTarget();
    C.setStatus(C.cancel ? "Stopped" : "Done", 1.0f);
    g_scanEnded = now();
    g_running = false;
    g_done = true;
    return 0;
}

bool startScan() {
    if (g_running || g_targets.empty()) return false;
    ss::C.t = g_targets[std::clamp(g_pick, 0, (int)g_targets.size() - 1)];
    g_list.clear();
    g_error.clear();
    g_done = false;
    g_running = true;
    g_scanStarted = now();
    HANDLE h = CreateThread(nullptr, 64u << 20, scanThread, nullptr, STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr);
    if (!h) { g_running = false; return false; }
    CloseHandle(h);
    return true;
}

ReportMeta reportMeta() {
    auto& t = ss::C.t;
    ReportMeta m;
    m.tool = "Kitty Structure Scanner";
    m.version = kVersion;
    m.info = {
        { "PC", computerName() }, { "User", userName() }, { "Windows", osName() },
        { "Game", t.label + (t.version.empty() ? "" : " " + t.version) },
        { "Process", fmt("%s (PID %lu)", u8(t.name).c_str(), t.pid) },
        { "Game started", timeText(t.started) + " (" + ageText(t.started) + ")" },
        { "Scan", timeText(g_scanStarted) + " - " + clockText(g_scanEnded) },
        { "Ran as admin", isAdmin() ? "yes" : "NO (results are incomplete)" },
    };
    m.label = [](const Finding& f) { return ss::verdictLabel(f); };
    m.color = [](const Finding& f) -> uint32_t {
        switch (f.sev) {
        case Sev::Critical: return 0xDE2C34;
        case Sev::Suspicious: return 0xFF8C28;
        case Sev::Review: return 0xF0C850;
        default: return f.score >= 2 ? 0x78A0DC : 0x7A7A80;
        }
    };
    m.footer = "Kitty Structure Scanner by pxych - github.com/kittypxych. Read-only: the game was not changed, paused or injected into. "
               "A clean scan only means no artifact meeting current criteria was found in the evidence collected.";
    return m;
}

void exportReport() {
    auto items = g_list.sorted();
    std::wstring name = wide(fmt("kitty-structure-scan_%s_%s", computerName().c_str(), timeText(now()).c_str()));
    for (auto& c : name) if (c == L':' || c == L' ') c = L'-';
    std::wstring saved = saveReportDialog(ui::window(), name, reportMeta(), items);
    if (!saved.empty()) ui::toast("Report saved: " + u8(saved));
}

void helpPopup() {
    if (g_showHelp) { ImGui::OpenPopup("How to read the results"); g_showHelp = false; }
    float s = ui::dpi();
    ImGui::SetNextWindowSize(ImVec2(660 * s, 0));
    if (!ImGui::BeginPopupModal("How to read the results", nullptr, ImGuiWindowFlags_NoResize)) return;
    auto row = [&](const char* tag, ImU32 c, const char* text) {
        ui::badge(tag, c, 104 * s);
        ImGui::SameLine();
        ui::wrapped(text);
    };
    row("STRONG", ui::col::RedHi, "Something normal Minecraft can't explain: a DLL hidden from Windows' list, code running from memory that "
                                  "belongs to no file, a deleted agent. Open it in System Informer as the finding says and screenshot it.");
    row("SUSPICIOUS", ui::col::Orange, "A real lead (an agent, a hook from an unknown DLL, cheat class names). Needs one more step before it is proof.");
    row("CHECK", ui::col::Yellow, "Usually explained by a launcher, overlay or mod. Ask the player about it.");
    row("NOTE", ui::col::Blue, "Context only.");
    ImGui::Spacing();
    ui::wrapped("Every finding has 'What it means' and 'Check it yourself' with the exact System Informer steps. Never ban on a line from "
                "this tool alone; confirm it, screenshot it, and follow your server's rules.", ui::col::Dim);
    ui::wrapped("Scan while the game is still open and in the state the player left it. Closing or restarting it wipes everything this tool looks at.", ui::col::Dim);
    ui::wrapped("This scanner only reads the game's memory. It doesn't inject anything, pause the game, connect to the internet or change files.", ui::col::Dim);
    ImGui::Spacing();
    if (ui::button("Close", ImVec2(120 * s, 0), true)) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

void verdictBanner() {
    float s = ui::dpi();
    int strong = g_list.count(Sev::Critical), sus = g_list.count(Sev::Suspicious), chk = g_list.count(Sev::Review);
    ImU32 c;
    std::string head, sub;
    if (!g_error.empty()) c = ui::col::Orange, head = "Scan didn't run", sub = g_error;
    else if (strong) c = ui::col::RedHi, head = fmt("%d strong finding%s", strong, strong == 1 ? "" : "s"),
                     sub = "Open each one and confirm it in System Informer while the game is still running.";
    else if (sus) c = ui::col::Orange, head = fmt("%d suspicious", sus), sub = "Real leads. Each needs one more step before it is proof.";
    else if (chk) c = ui::col::Yellow, head = "Nothing serious found", sub = fmt("%d item%s to ask the player about.", chk, chk == 1 ? "" : "s");
    else c = ui::col::Green, head = "Clean", sub = "A clean scan only means no artifact meeting current criteria was found. DMA and second-PC cheats never show here.";
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 p = ImGui::GetCursorScreenPos();
    float w = ImGui::GetContentRegionAvail().x, h = 52 * s;
    ImVec4 cv = ImGui::ColorConvertU32ToFloat4(c);
    dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), ImGui::ColorConvertFloat4ToU32(ImVec4(cv.x, cv.y, cv.z, 0.10f)), 6 * s);
    dl->AddRectFilled(p, ImVec2(p.x + 4 * s, p.y + h), c, 2 * s);
    ImGui::SetCursorScreenPos(ImVec2(p.x + 16 * s, p.y + 7 * s));
    ImGui::PushFont(ui::font(ui::Font::Title));
    ImGui::TextColored(cv, "%s", head.c_str());
    ImGui::PopFont();
    ImGui::SetCursorScreenPos(ImVec2(p.x + 16 * s, p.y + 30 * s));
    ImGui::PushStyleColor(ImGuiCol_Text, ui::col::Dim);
    ImGui::TextUnformatted(sub.c_str());
    ImGui::PopStyleColor();
    ImGui::SetCursorScreenPos(ImVec2(p.x, p.y + h + 8 * s));
}

void verdictCell(ss::V v) {
    if (v == ss::V::None) return;
    ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(colorOf(v)), "%s", labelOf(v));
}

void dllTable(ImVec2 size) {
    auto& rows = ss::C.modRows;
    ImGuiTableFlags fl = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_Resizable |
                         ImGuiTableFlags_SizingStretchProp;
    if (!ImGui::BeginTable("dlls", 6, fl, size)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 96 * ui::dpi());
    ImGui::TableSetupColumn("DLL", 0, 1.4f);
    ImGui::TableSetupColumn("Where", 0, 1.0f);
    ImGui::TableSetupColumn("Signed by", 0, 1.4f);
    ImGui::TableSetupColumn("Threads", ImGuiTableColumnFlags_WidthFixed, 60 * ui::dpi());
    ImGui::TableSetupColumn("Note", 0, 2.2f);
    ImGui::TableHeadersRow();
    // worst first, keep Windows' load order otherwise
    std::vector<const ss::ModuleRow*> v;
    for (auto& r : rows) v.push_back(&r);
    std::stable_sort(v.begin(), v.end(), [](auto* a, auto* b) { return a->v > b->v; });
    for (auto* r : v) {
        ImGui::TableNextRow();
        ImGui::TableNextColumn(); verdictCell(r->v);
        ImGui::TableNextColumn(); ImGui::TextUnformatted(r->name.c_str()); ui::tooltip(r->path.c_str());
        ImGui::TableNextColumn(); ImGui::TextUnformatted(r->place.c_str());
        ImGui::TableNextColumn(); ImGui::TextUnformatted(r->sign.c_str());
        ImGui::TableNextColumn(); if (r->threads) ImGui::Text("%d", r->threads);
        ImGui::TableNextColumn(); ImGui::PushStyleColor(ImGuiCol_Text, ui::col::Dim); ImGui::TextUnformatted(r->note.c_str()); ImGui::PopStyleColor();
    }
    ImGui::EndTable();
}

void threadTable(ImVec2 size) {
    auto& rows = ss::C.threads;
    ImGuiTableFlags fl = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_Resizable |
                         ImGuiTableFlags_SizingStretchProp;
    if (!ImGui::BeginTable("threads", 6, fl, size)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 96 * ui::dpi());
    ImGui::TableSetupColumn("TID", ImGuiTableColumnFlags_WidthFixed, 64 * ui::dpi());
    ImGui::TableSetupColumn("Name", 0, 1.4f);
    ImGui::TableSetupColumn("Starts at", 0, 1.1f);
    ImGui::TableSetupColumn("Start is in", 0, 2.0f);
    ImGui::TableSetupColumn("Created", 0, 0.9f);
    ImGui::TableHeadersRow();
    std::vector<const ss::ThreadRow*> v;
    for (auto& r : rows) v.push_back(&r);
    std::stable_sort(v.begin(), v.end(), [](auto* a, auto* b) { return a->v > b->v; });
    for (auto* r : v) {
        ImGui::TableNextRow();
        ImGui::TableNextColumn(); verdictCell(r->v);
        ImGui::TableNextColumn(); ImGui::Text("%lu", r->tid);
        ImGui::TableNextColumn(); ImGui::TextUnformatted(r->name.c_str());
        ImGui::TableNextColumn(); ImGui::PushFont(ui::font(ui::Font::Mono)); ImGui::TextUnformatted(ss::addr(r->start).c_str()); ImGui::PopFont();
        ImGui::TableNextColumn(); ImGui::TextUnformatted(r->where.c_str());
        ImGui::TableNextColumn(); ImGui::PushStyleColor(ImGuiCol_Text, ui::col::Dim); ImGui::TextUnformatted(r->created ? clockText(r->created).c_str() : ""); ImGui::PopStyleColor();
    }
    ImGui::EndTable();
}

void stringTable(ImVec2 size) {
    auto& rows = ss::C.strings;
    if (rows.empty()) {
        ui::wrapped("No cheat strings found in the game's memory. Renamed or obfuscated clients won't show here, so this clears no one.", ui::col::Dim);
        return;
    }
    ImGuiTableFlags fl = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_Resizable |
                         ImGuiTableFlags_SizingStretchProp;
    if (!ImGui::BeginTable("strings", 6, fl, size)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 96 * ui::dpi());
    ImGui::TableSetupColumn("String", 0, 1.2f);
    ImGui::TableSetupColumn("What", 0, 0.9f);
    ImGui::TableSetupColumn("Where", 0, 1.0f);
    ImGui::TableSetupColumn("Times", ImGuiTableColumnFlags_WidthFixed, 60 * ui::dpi());
    ImGui::TableSetupColumn("Found in", 0, 2.6f);
    ImGui::TableHeadersRow();
    for (auto& r : rows) {   // already worst first
        ImGui::TableNextRow();
        ImGui::TableNextColumn(); verdictCell(r.v);
        ImGui::TableNextColumn(); ImGui::TextUnformatted(r.text.c_str()); ui::tooltip(("First at " + ss::addr(r.first)).c_str());
        ImGui::TableNextColumn(); ImGui::TextUnformatted(r.what.c_str());
        ImGui::TableNextColumn(); ImGui::TextUnformatted(r.where.c_str());
        ImGui::TableNextColumn(); ImGui::Text("%d", r.count);
        ImGui::TableNextColumn(); ImGui::PushFont(ui::font(ui::Font::Mono)); ImGui::TextUnformatted(r.sample.c_str()); ImGui::PopFont();
        ui::tooltip(r.sample.c_str());
    }
    ImGui::EndTable();
}

void frame() {
    float s = ui::dpi();
    bool running = g_running;

    // ---- game picker
    ImGui::BeginDisabled(running);
    ImGui::AlignTextToFramePadding();
    ImGui::TextUnformatted("Game");
    ImGui::SameLine();
    float right = ImGui::GetWindowContentRegionMax().x;
    ImGui::SetNextItemWidth(std::max(200 * s, right - 560 * s));
    std::string preview = g_targets.empty() ? "No Java process found - start Minecraft, then press Refresh"
                                            : targetText(g_targets[std::clamp(g_pick, 0, (int)g_targets.size() - 1)]);
    if (ImGui::BeginCombo("##game", preview.c_str())) {
        for (int i = 0; i < (int)g_targets.size(); i++) {
            if (ImGui::Selectable(targetText(g_targets[i]).c_str(), i == g_pick)) g_pick = i;
            if (!g_targets[i].minecraft) { ImGui::SameLine(); ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(ui::col::Faint), "(not Minecraft?)"); }
        }
        ImGui::EndCombo();
    }
    ImGui::SameLine();
    if (ui::button("Refresh", ImVec2(90 * s, 0))) refreshTargets();
    ImGui::EndDisabled();

    ImGui::SameLine(right - 410 * s);
    if (ui::button("?", ImVec2(36 * s, 0))) g_showHelp = true;
    ui::tooltip("How to read the results");
    ImGui::SameLine();
    if (ui::button("Export report", ImVec2(130 * s, 0), false, g_done && !running && g_error.empty())) exportReport();
    ImGui::SameLine();
    if (running) {
        if (ui::button("Stop", ImVec2(220 * s, 0))) ss::C.cancel = true;
    } else if (ui::button(g_done ? "Scan again" : "Scan", ImVec2(220 * s, 0), true, !g_targets.empty())) {
        startScan();
    }
    ImGui::Spacing();

    if (!isAdmin())
        ui::wrapped("Not running as administrator. Most of the game's memory, its threads and its open files can't be read. Close it and run it as admin.",
                    ui::col::Orange);

    if (running) {
        std::string st;
        { std::lock_guard<std::mutex> g(ss::C.statusMutex); st = ss::C.status; }
        ImGui::PushStyleColor(ImGuiCol_PlotHistogram, ui::col::Red);
        ImGui::ProgressBar(ss::C.progress.load(), ImVec2(-1, 6 * s), "");
        ImGui::PopStyleColor();
        ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(ui::col::Dim), "%s...  %zu findings so far", st.c_str(), g_list.size());
    } else if (g_done) {
        verdictBanner();
    }

    // ---- tabs (tables only once the scan is done: the scan thread fills them)
    if (g_done && !running && g_error.empty()) {
        const char* tabs[] = { "Findings", "DLLs", "Threads", "Strings" };
        for (int i = 0; i < 4; i++) {
            if (i) ImGui::SameLine();
            std::string l = tabs[i];
            if (i == 1) l += fmt(" (%zu)", ss::C.modRows.size());
            if (i == 2) l += fmt(" (%zu)", ss::C.threads.size());
            if (i == 3) l += fmt(" (%zu)", ss::C.strings.size());
            if (ui::button(l.c_str(), ImVec2(140 * s, 0), g_tab == i)) g_tab = i;
        }
        ImGui::Spacing();
    } else {
        g_tab = 0;
    }

    ImVec2 avail = ImGui::GetContentRegionAvail();
    if (g_tab == 1) dllTable(avail);
    else if (g_tab == 2) threadTable(avail);
    else if (g_tab == 3) stringTable(avail);
    else g_view.draw(g_list, avail);
    helpPopup();
}

// KittyStructureScanner.exe --report <file.html|file.txt> [--pid N]
// No window. Exit code: 2 = STRONG findings, 1 = SUSPICIOUS, 0 = neither, 3 = couldn't scan.
int headless(const std::wstring& out, int argc, wchar_t** argv) {
    refreshTargets();
    DWORD pid = 0;
    for (int i = 1; i + 1 < argc; i++)
        if (!_wcsicmp(argv[i], L"--pid")) pid = (DWORD)_wtoi(argv[i + 1]);
    if (pid) {
        auto it = std::find_if(g_targets.begin(), g_targets.end(), [&](auto& t) { return t.pid == pid; });
        if (it == g_targets.end()) return 3;
        g_pick = (int)(it - g_targets.begin());
    }
    if (g_targets.empty()) return 3;
    if (!startScan()) return 3;
    while (g_running) Sleep(100);
    if (!g_error.empty()) return 3;
    auto items = g_list.sorted();
    std::string text = iends(u8(out), ".html") || iends(u8(out), ".htm") ? reportHtml(reportMeta(), items) : reportText(reportMeta(), items);
    HANDLE f = CreateFileW(out.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return 3;
    DWORD w = 0;
    WriteFile(f, text.data(), (DWORD)text.size(), &w, nullptr);
    CloseHandle(f);
    return g_list.count(Sev::Critical) ? 2 : g_list.count(Sev::Suspicious) ? 1 : 0;
}

} // namespace

int WINAPI WinMain(HINSTANCE inst, HINSTANCE, LPSTR, int) {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    for (int i = 1; argv && i + 1 < argc; i++)
        if (!_wcsicmp(argv[i], L"--report")) return headless(argv[i + 1], argc, argv);

    refreshTargets();
    for (int i = 1; argv && i < argc; i++)
        if (!_wcsicmp(argv[i], L"--scan")) startScan();
    g_view.label =[](const Finding& f) { return ss::verdictLabel(f); };
    g_view.color = [](const Finding& f) { return colorOf(f); };
    g_view.isRoutine = [](const Finding& f) { return f.sev == Sev::Info && f.score < 2; };
    g_view.sevNames = { "NOTE", "CHECK", "SUSPICIOUS", "STRONG" };
    g_view.emptyText = "Pick the game and press Scan. It reads the game's memory, DLLs, threads, launch options and open files. "
                       "Nothing is injected or changed. Takes about 10-60 seconds.";
    ui::AppInfo info{ L"Kitty Structure Scanner", "Kitty Structure Scanner", kVersion };
    return ui::run(inst, info, frame);
}

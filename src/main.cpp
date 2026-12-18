// Kitty Structure Scanner: window, game picker, the two scans (game / PC) and report export.
#include "common/ui.h"
#include "common/report.h"
#include "scan.h"

#include <shellapi.h>

using namespace kitty;

namespace {

const char* kVersion = "v3.4.0";

// One scan's results. The game scan and the PC scan are separate; only one runs at a time.
struct Run {
    FindingList list;
    ui::FindingsView view;
    std::atomic<bool> running{ false }, done{ false };
    Time started = 0, ended = 0;
    std::string error;
};
Run g_game, g_pc;

std::vector<ss::Target> g_targets;
int g_pick = 0;
bool g_showHelp = false;

enum Page { PGame, PDlls, PThreads, PStrings, PPc, PPrograms, PDevices };
int g_page = PGame;

bool busy() { return g_game.running || g_pc.running; }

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

// Worst verdict in a list, as a colour (0 = nothing worth a dot).
ImU32 worstColor(const FindingList& l) {
    if (l.count(Sev::Critical)) return ui::col::RedHi;
    if (l.count(Sev::Suspicious)) return ui::col::Orange;
    if (l.count(Sev::Review)) return ui::col::Yellow;
    return 0;
}

template <class Rows> ImU32 worstColor(const Rows& rows) {
    ss::V w = ss::V::None;
    for (auto& r : rows) w = std::max(w, r.v);
    return w == ss::V::None ? 0 : colorOf(w);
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

std::string targetShort(const ss::Target& t) {
    return t.label + (t.version.empty() ? "" : " " + t.version) + fmt("  (PID %lu)", t.pid);
}

DWORD WINAPI gameThread(void*) {
    using namespace ss;
    C.cancel = false;
    C.out = &g_game.list;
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
        g_game.error = err;
    }
    closeTarget();
    C.setStatus(C.cancel ? "Stopped" : "Done", 1.0f);
    g_game.ended = now();
    g_game.running = false;
    g_game.done = true;
    return 0;
}

DWORD WINAPI pcThread(void*) {
    using namespace ss;
    C.cancel = false;
    C.out = &g_pc.list;
    C.setStatus("Starting", 0.02f);
    scanPc();
    C.setStatus(C.cancel ? "Stopped" : "Done", 1.0f);
    g_pc.ended = now();
    g_pc.running = false;
    g_pc.done = true;
    return 0;
}

bool start(Run& r, LPTHREAD_START_ROUTINE fn) {
    if (busy()) return false;
    r.list.clear();
    r.error.clear();
    r.done = false;
    r.running = true;
    r.started = now();
    HANDLE h = CreateThread(nullptr, 64u << 20, fn, nullptr, STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr);
    if (!h) { r.running = false; return false; }
    CloseHandle(h);
    return true;
}

bool startGame() {
    if (busy() || g_targets.empty()) return false;
    ss::C.t = g_targets[std::clamp(g_pick, 0, (int)g_targets.size() - 1)];
    return start(g_game, gameThread);
}

bool startPc() { return start(g_pc, pcThread); }

bool hasResults(const Run& r) { return r.done && !r.running && r.error.empty(); }

ReportMeta reportMeta() {
    auto& t = ss::C.t;
    ReportMeta m;
    m.tool = "Kitty Structure Scanner";
    m.version = kVersion;
    m.info = { { "PC", computerName() }, { "User", userName() }, { "Windows", osName() } };
    if (hasResults(g_game)) {
        m.info.push_back({ "Game", t.label + (t.version.empty() ? "" : " " + t.version) });
        m.info.push_back({ "Process", fmt("%s (PID %lu)", u8(t.name).c_str(), t.pid) });
        m.info.push_back({ "Game started", timeText(t.started) + " (" + ageText(t.started) + ")" });
        m.info.push_back({ "Game scan", timeText(g_game.started) + " - " + clockText(g_game.ended) });
    }
    if (hasResults(g_pc)) m.info.push_back({ "PC scan", timeText(g_pc.started) + " - " + clockText(g_pc.ended) });
    m.info.push_back({ "Windows started", timeText(bootTime()) });
    m.info.push_back({ "Ran as admin", isAdmin() ? "yes" : "NO (results are incomplete)" });
    m.label = [](const Finding& f) { return ss::verdictLabel(f); };
    m.color = [](const Finding& f) -> uint32_t {
        switch (f.sev) {
        case Sev::Critical: return 0xDE2C34;
        case Sev::Suspicious: return 0xFF8C28;
        case Sev::Review: return 0xF0C850;
        default: return f.score >= 2 ? 0x78A0DC : 0x7A7A80;
        }
    };
    m.footer = "Kitty Structure Scanner by pxych - github.com/kittypxych. Read-only: nothing was changed, paused or injected into. "
               "A clean scan only means no artifact meeting current criteria was found in the evidence collected.";
    return m;
}

std::vector<Finding> reportItems() {
    std::vector<Finding> items;
    if (hasResults(g_game)) items = g_game.list.sorted();
    if (hasResults(g_pc)) {
        auto pc = g_pc.list.sorted();
        items.insert(items.end(), pc.begin(), pc.end());
    }
    std::stable_sort(items.begin(), items.end(), [](auto& a, auto& b) { return a.sev > b.sev; });
    return items;
}

void exportReport() {
    std::wstring name = wide(fmt("kitty-structure-scan_%s_%s", computerName().c_str(), timeText(now()).c_str()));
    for (auto& c : name) if (c == L':' || c == L' ') c = L'-';
    std::wstring saved = saveReportDialog(ui::window(), name, reportMeta(), reportItems());
    if (!saved.empty()) ui::toast("Report saved: " + u8(saved));
}

void helpPopup() {
    if (g_showHelp) { ImGui::OpenPopup("How to read the results"); g_showHelp = false; }
    float s = ui::dpi();
    ImGui::SetNextWindowSize(ImVec2(680 * s, 0));
    if (!ImGui::BeginPopupModal("How to read the results", nullptr, ImGuiWindowFlags_NoResize)) return;
    auto row = [&](const char* tag, ImU32 c, const char* text) {
        ui::badge(tag, c, 104 * s);
        ImGui::SameLine();
        ui::wrapped(text);
    };
    row("STRONG", ui::col::RedHi, "Something a clean PC can't explain: a DLL hidden from Windows' list, code running from memory that belongs "
                                  "to no file, a cheat client that ran, a DMA card. Confirm it as the finding says and screenshot it.");
    row("SUSPICIOUS", ui::col::Orange, "A real lead (an agent, a hook from an unknown DLL, a clicker script, a service restarted after boot). "
                                       "Needs one more step before it is proof.");
    row("CHECK", ui::col::Yellow, "Usually explained by a launcher, overlay, mod or tweak. Ask the player about it.");
    row("NOTE", ui::col::Blue, "Context only.");
    ImGui::Spacing();
    ui::wrapped("Scan game reads the running game: its memory, DLLs, threads, launch options, open files and loaded classes.", ui::col::Dim);
    ui::wrapped("Scan PC reads the rest of the computer: program paths left in the memory of Windows services (PcaSvc, DPS, SysMain, "
                "DiagTrack, DusmSvc, Appinfo, explorer), the DNS cache, DMA cards and programmable mouse / keyboard boards, mouse software "
                "macros, AutoHotkey, and jars outside the game.", ui::col::Dim);
    ui::wrapped("Every finding has 'What it means' and 'Check it yourself' with the exact steps. Never ban on a line from this tool alone; "
                "confirm it, screenshot it, and follow your server's rules. Scan before the player restarts anything: a restart wipes most "
                "of what both scans read.", ui::col::Dim);
    ui::wrapped("Read-only: nothing is injected, paused, changed or sent anywhere.", ui::col::Dim);
    ImGui::Spacing();
    if (ui::button("Close", ImVec2(120 * s, 0), true)) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

void verdictBanner(const Run& r, bool pc) {
    float s = ui::dpi();
    int strong = r.list.count(Sev::Critical), sus = r.list.count(Sev::Suspicious), chk = r.list.count(Sev::Review);
    ImU32 c;
    std::string head, sub;
    if (!r.error.empty()) c = ui::col::Orange, head = "Scan didn't run", sub = r.error;
    else if (strong) c = ui::col::RedHi, head = fmt("%d strong finding%s", strong, strong == 1 ? "" : "s"),
                     sub = pc ? "Open each one and confirm it before the player restarts the PC." : "Open each one and confirm it while the game is still running.";
    else if (sus) c = ui::col::Orange, head = fmt("%d suspicious", sus), sub = "Real leads. Each needs one more step before it is proof.";
    else if (chk) c = ui::col::Yellow, head = "Nothing serious found", sub = fmt("%d item%s to ask the player about.", chk, chk == 1 ? "" : "s");
    else c = ui::col::Green, head = "Clean",
         sub = pc ? "No traces in services, devices, macro software or jars. Cheats that leave none still won't show."
                  : "No artifact meeting current criteria. DMA and second-PC cheats never show in the game; run Scan PC too.";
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

void progress(const Run& r) {
    float s = ui::dpi();
    std::string st;
    { std::lock_guard<std::mutex> g(ss::C.statusMutex); st = ss::C.status; }
    ImGui::PushStyleColor(ImGuiCol_PlotHistogram, ui::col::Red);
    ImGui::ProgressBar(ss::C.progress.load(), ImVec2(-1, 6 * s), "");
    ImGui::PopStyleColor();
    ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(ui::col::Dim), "%s...  %zu findings so far", st.c_str(), r.list.size());
    ImGui::Spacing();
}

void verdictCell(ss::V v) {
    if (v == ss::V::None) return;
    ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(colorOf(v)), "%s", labelOf(v));
}

void dimText(const std::string& t) {
    ImGui::PushStyleColor(ImGuiCol_Text, ui::col::Dim);
    ImGui::TextUnformatted(t.c_str());
    ImGui::PopStyleColor();
}

const ImGuiTableFlags kTable = ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_Resizable |
                               ImGuiTableFlags_SizingStretchProp;

void dllTable(ImVec2 size) {
    auto& rows = ss::C.modRows;
    if (!ImGui::BeginTable("dlls", 6, kTable, size)) return;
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
        ImGui::TableNextColumn(); dimText(r->note);
    }
    ImGui::EndTable();
}

void threadTable(ImVec2 size) {
    auto& rows = ss::C.threads;
    if (!ImGui::BeginTable("threads", 6, kTable, size)) return;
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
        ImGui::TableNextColumn(); dimText(r->created ? clockText(r->created) : "");
    }
    ImGui::EndTable();
}

void stringTable(ImVec2 size) {
    auto& rows = ss::C.strings;
    if (rows.empty()) {
        ui::wrapped("No cheat strings found in the game's memory. Renamed or obfuscated clients won't show here, so this clears no one.", ui::col::Dim);
        return;
    }
    if (!ImGui::BeginTable("strings", 6, kTable, size)) return;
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

char g_progFilter[128] = {};

void programTable(ImVec2 size) {
    auto& rows = ss::C.execRows;
    float s = ui::dpi();
    ImGui::SetNextItemWidth(320 * s);
    ImGui::InputTextWithHint("##pf", "Filter by name or path", g_progFilter, sizeof(g_progFilter));
    ImGui::SameLine();
    dimText(fmt("%zu programs, scripts and jars with a trace on this PC", rows.size()));
    std::string q = lower(g_progFilter);
    std::vector<const ss::ExecRow*> v;
    for (auto& r : rows)
        if (q.empty() || lower(r.path).find(q) != std::string::npos || lower(r.name).find(q) != std::string::npos) v.push_back(&r);
    size = ImGui::GetContentRegionAvail();
    if (!ImGui::BeginTable("programs", 6, kTable, size)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 96 * s);
    ImGui::TableSetupColumn("Name", 0, 1.0f);
    ImGui::TableSetupColumn("On disk", ImGuiTableColumnFlags_WidthFixed, 80 * s);
    ImGui::TableSetupColumn("Seen in", 0, 1.2f);
    ImGui::TableSetupColumn("Place", 0, 0.8f);
    ImGui::TableSetupColumn("Path", 0, 2.6f);
    ImGui::TableHeadersRow();
    ImGuiListClipper clip;
    clip.Begin((int)v.size());
    while (clip.Step())
        for (int i = clip.DisplayStart; i < clip.DisplayEnd; i++) {
            auto* r = v[i];
            ImGui::TableNextRow();
            ImGui::TableNextColumn(); verdictCell(r->v);
            ImGui::TableNextColumn(); ImGui::TextUnformatted(r->name.c_str()); if (!r->note.empty()) ui::tooltip(r->note.c_str());
            ImGui::TableNextColumn();
            if (r->disk == "yes" || r->disk.empty()) dimText(r->disk);
            else ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(ui::col::Orange), "%s", r->disk.c_str());
            ImGui::TableNextColumn(); ImGui::TextUnformatted(r->seen.c_str());
            ImGui::TableNextColumn(); dimText(r->place);
            ImGui::TableNextColumn(); dimText(r->path); ui::tooltip(r->path.c_str());
        }
    ImGui::EndTable();
}

void deviceTable(ImVec2 size) {
    auto& rows = ss::C.devices;
    float s = ui::dpi();
    if (!ImGui::BeginTable("devices", 6, kTable, size)) return;
    ImGui::TableSetupScrollFreeze(0, 1);
    ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 96 * s);
    ImGui::TableSetupColumn("Device", 0, 1.6f);
    ImGui::TableSetupColumn("Type", 0, 0.7f);
    ImGui::TableSetupColumn("ID", 0, 1.2f);
    ImGui::TableSetupColumn("Now", ImGuiTableColumnFlags_WidthFixed, 80 * s);
    ImGui::TableSetupColumn("Note", 0, 2.0f);
    ImGui::TableHeadersRow();
    for (auto& r : rows) {
        ImGui::TableNextRow();
        ImGui::TableNextColumn(); verdictCell(r.v);
        ImGui::TableNextColumn(); ImGui::TextUnformatted(r.name.empty() ? "(no name)" : r.name.c_str());
        ImGui::TableNextColumn(); dimText(r.kind);
        ImGui::TableNextColumn(); ImGui::PushFont(ui::font(ui::Font::Mono)); ImGui::TextUnformatted(r.id.c_str()); ImGui::PopFont();
        ImGui::TableNextColumn();
        if (r.present) ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(ui::col::Green), "connected");
        else dimText("seen before");
        ImGui::TableNextColumn(); dimText(r.note);
    }
    ImGui::EndTable();
}

// ---------------------------------------------------------------- sidebar

void navItem(int page, const char* label, const std::string& count, ImU32 dot, bool enabled) {
    float s = ui::dpi();
    float w = ImGui::GetContentRegionAvail().x, h = 30 * s;
    ImVec2 p = ImGui::GetCursorScreenPos();
    bool sel = g_page == page;
    ImGui::PushID(page);
    ImGui::BeginDisabled(!enabled);
    if (ImGui::InvisibleButton("nav", ImVec2(w, h))) g_page = page;
    bool hov = ImGui::IsItemHovered();
    ImGui::EndDisabled();
    ImGui::PopID();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    if (sel || hov) dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), sel ? ui::col::Panel2 : IM_COL32(255, 255, 255, 8), 5 * s);
    if (sel) dl->AddRectFilled(ImVec2(p.x, p.y + 6 * s), ImVec2(p.x + 3 * s, p.y + h - 6 * s), ui::col::Red, 2 * s);
    float ty = p.y + (h - ImGui::GetTextLineHeight()) * 0.5f;
    dl->AddText(ImVec2(p.x + 14 * s, ty), !enabled ? ui::col::Faint : sel ? ui::col::Text : ui::col::Dim, label);
    float right = p.x + w - 10 * s;
    if (!count.empty()) {
        ImVec2 cs = ImGui::CalcTextSize(count.c_str());
        dl->AddText(ImVec2(right - cs.x, ty), ui::col::Faint, count.c_str());
        right -= cs.x + 8 * s;
    }
    if (dot) dl->AddCircleFilled(ImVec2(right - 3 * s, p.y + h * 0.5f), 3.5f * s, dot);
}

void scanButton(Run& r, const char* label, bool (*startFn)(), bool canStart) {
    float s = ui::dpi();
    ImVec2 size(-1, 38 * s);
    if (r.running) {
        if (ui::button("Stop", size)) ss::C.cancel = true;
    } else if (ui::button(r.done ? (std::string(label) + " again").c_str() : label, size, true, canStart && !busy())) {
        if (startFn()) g_page = &r == &g_pc ? PPc : PGame;
    }
}

std::string countText(size_t n, bool ready) { return ready ? std::to_string(n) : std::string(); }

void sidebar() {
    float s = ui::dpi();
    bool running = busy();

    ImGui::Dummy(ImVec2(0, 2 * s));
    ImGui::PushFont(ui::font(ui::Font::Bold));
    ImGui::TextUnformatted("Structure Scanner");
    ImGui::PopFont();
    ImGui::SameLine();
    ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(ui::col::Faint), "%s", kVersion);
    ImGui::Dummy(ImVec2(0, 8 * s));

    // ---- game
    ui::sectionLabel("GAME");
    ImGui::BeginDisabled(running);
    float w = ImGui::GetContentRegionAvail().x;
    ImGui::SetNextItemWidth(w - 40 * s);
    std::string preview = g_targets.empty() ? "No Java process found" : targetShort(g_targets[std::clamp(g_pick, 0, (int)g_targets.size() - 1)]);
    if (ImGui::BeginCombo("##game", preview.c_str(), ImGuiComboFlags_HeightLarge)) {
        for (int i = 0; i < (int)g_targets.size(); i++) {
            if (ImGui::Selectable(targetText(g_targets[i]).c_str(), i == g_pick)) g_pick = i;
            if (!g_targets[i].minecraft) { ImGui::SameLine(); ImGui::TextColored(ImGui::ColorConvertU32ToFloat4(ui::col::Faint), "(not Minecraft?)"); }
        }
        ImGui::EndCombo();
    }
    if (!g_targets.empty()) ui::tooltip(targetText(g_targets[std::clamp(g_pick, 0, (int)g_targets.size() - 1)]).c_str());
    ImGui::SameLine(0, 6 * s);
    if (ui::button("R", ImVec2(34 * s, 0))) refreshTargets();
    ui::tooltip("Refresh the list of Java processes");
    ImGui::EndDisabled();
    if (g_targets.empty()) dimText("Start Minecraft, then press R.");
    ImGui::Dummy(ImVec2(0, 2 * s));
    scanButton(g_game, "Scan game", startGame, !g_targets.empty());
    ImGui::Dummy(ImVec2(0, 4 * s));
    bool gameReady = hasResults(g_game);
    navItem(PGame, "Findings", countText(g_game.list.size(), g_game.done || g_game.running), worstColor(g_game.list), true);
    navItem(PDlls, "DLLs", countText(ss::C.modRows.size(), gameReady), gameReady ? worstColor(ss::C.modRows) : 0, gameReady);
    navItem(PThreads, "Threads", countText(ss::C.threads.size(), gameReady), gameReady ? worstColor(ss::C.threads) : 0, gameReady);
    navItem(PStrings, "Strings", countText(ss::C.strings.size(), gameReady), gameReady ? worstColor(ss::C.strings) : 0, gameReady);

    ImGui::Dummy(ImVec2(0, 14 * s));
    // ---- PC
    ui::sectionLabel("PC");
    dimText("Services, DMA, macros, jars");
    ImGui::Dummy(ImVec2(0, 2 * s));
    scanButton(g_pc, "Scan PC", startPc, true);
    ImGui::Dummy(ImVec2(0, 4 * s));
    bool pcReady = hasResults(g_pc);
    navItem(PPc, "Findings", countText(g_pc.list.size(), g_pc.done || g_pc.running), worstColor(g_pc.list), true);
    navItem(PPrograms, "Programs", countText(ss::C.execRows.size(), pcReady), pcReady ? worstColor(ss::C.execRows) : 0, pcReady);
    navItem(PDevices, "Devices", countText(ss::C.devices.size(), pcReady), pcReady ? worstColor(ss::C.devices) : 0, pcReady);

    // ---- bottom
    float bottom = ImGui::GetWindowHeight() - ImGui::GetStyle().WindowPadding.y;
    float need = (isAdmin() ? 0 : 58 * s) + 2 * (ImGui::GetFrameHeight() + ImGui::GetStyle().ItemSpacing.y);
    if (ImGui::GetCursorPosY() < bottom - need) ImGui::SetCursorPosY(bottom - need);
    if (!isAdmin()) ui::wrapped("Not running as admin: most of the game and the services can't be read.", ui::col::Orange);
    bool canExport = !running && (hasResults(g_game) || hasResults(g_pc));
    if (ui::button("Export report", ImVec2(-1, 0), false, canExport)) exportReport();
    if (ui::button("How to read the results", ImVec2(-1, 0))) g_showHelp = true;
}

// ---------------------------------------------------------------- main area

void header(const char* title, const char* sub) {
    ImGui::PushFont(ui::font(ui::Font::Title));
    ImGui::TextUnformatted(title);
    ImGui::PopFont();
    dimText(sub);
    ImGui::Dummy(ImVec2(0, 4 * ui::dpi()));
}

void content() {
    bool pc = g_page >= PPc;
    Run& r = pc ? g_pc : g_game;
    static const char* titles[] = { "Game findings", "DLLs in the game", "Game threads", "Cheat strings in the game", "PC findings",
                                    "Programs with a trace", "Devices" };
    static const char* subs[] = {
        "What the game scan found, worst first.",
        "Every DLL loaded in the game, with its signature and any code changes.",
        "Every thread in the game and where it starts.",
        "Known cheat client and module names found in the game's memory.",
        "What the PC scan found, worst first.",
        "Programs, scripts and jars found in service / explorer memory, running now, or recently saved. Deleted ones first.",
        "PCI, USB and input devices Windows has seen, connected or not.",
    };
    header(titles[g_page], subs[g_page]);
    if (r.running) progress(r);
    else if (r.done && (g_page == PGame || g_page == PPc)) verdictBanner(r, pc);

    ImVec2 avail = ImGui::GetContentRegionAvail();
    bool ready = hasResults(r);
    switch (g_page) {
    case PDlls: if (ready) dllTable(avail); break;
    case PThreads: if (ready) threadTable(avail); break;
    case PStrings: if (ready) stringTable(avail); break;
    case PPrograms: if (ready) programTable(avail); break;
    case PDevices: if (ready) deviceTable(avail); break;
    default: r.view.draw(r.list, avail); break;
    }
}

void frame() {
    float s = ui::dpi();
    ImGui::PushStyleColor(ImGuiCol_ChildBg, ui::col::Panel);
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 8 * s);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12 * s, 12 * s));
    ImGui::BeginChild("side", ImVec2(260 * s, 0), ImGuiChildFlags_AlwaysUseWindowPadding);
    sidebar();
    ImGui::EndChild();
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor();
    ImGui::SameLine(0, 14 * s);
    ImGui::BeginChild("main", ImVec2(0, 0));
    content();
    ImGui::EndChild();
    helpPopup();
}

// KittyStructureScanner.exe --report <file.html|file.txt> [--pid N] [--pc]
// No window. --pc scans the PC; with --pc the game is scanned only if --pid is given too.
// Exit code: 2 = STRONG findings, 1 = SUSPICIOUS, 0 = neither, 3 = couldn't scan.
int headless(const std::wstring& out, int argc, wchar_t** argv) {
    DWORD pid = 0;
    bool pc = false;
    for (int i = 1; i < argc; i++) {
        if (!_wcsicmp(argv[i], L"--pc")) pc = true;
        if (i + 1 < argc && !_wcsicmp(argv[i], L"--pid")) pid = (DWORD)_wtoi(argv[i + 1]);
    }
    bool game = !pc || pid;
    if (game) {
        refreshTargets();
        if (pid) {
            auto it = std::find_if(g_targets.begin(), g_targets.end(), [&](auto& t) { return t.pid == pid; });
            if (it == g_targets.end()) return 3;
            g_pick = (int)(it - g_targets.begin());
        }
        if (!startGame()) return 3;
        while (g_game.running) Sleep(100);
        if (!g_game.error.empty()) return 3;
    }
    if (pc) {
        if (!startPc()) return 3;
        while (g_pc.running) Sleep(100);
    }
    auto items = reportItems();
    std::string text = iends(u8(out), ".html") || iends(u8(out), ".htm") ? reportHtml(reportMeta(), items) : reportText(reportMeta(), items);
    HANDLE f = CreateFileW(out.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) return 3;
    DWORD w = 0;
    WriteFile(f, text.data(), (DWORD)text.size(), &w, nullptr);
    CloseHandle(f);
    int strong = 0, sus = 0;
    for (auto& i : items) strong += i.sev == Sev::Critical, sus += i.sev == Sev::Suspicious;
    return strong ? 2 : sus ? 1 : 0;
}

void setupView(ui::FindingsView& v, const char* empty) {
    v.label = [](const Finding& f) { return ss::verdictLabel(f); };
    v.color = [](const Finding& f) { return colorOf(f); };
    v.isRoutine = [](const Finding& f) { return f.sev == Sev::Info && f.score < 2; };
    v.sevNames = { "NOTE", "CHECK", "SUSPICIOUS", "STRONG" };
    v.emptyText = empty;
}

} // namespace

int WINAPI WinMain(HINSTANCE inst, HINSTANCE, LPSTR, int) {
    int argc = 0;
    wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv && argc == 2 && !_wcsicmp(argv[1], L"--selftest")) return ss::pcSelfTest();
    for (int i = 1; argv && i + 1 < argc; i++)
        if (!_wcsicmp(argv[i], L"--report")) return headless(argv[i + 1], argc, argv);

    refreshTargets();
    for (int i = 1; argv && i < argc; i++) {
        if (!_wcsicmp(argv[i], L"--scan")) startGame();
        if (!_wcsicmp(argv[i], L"--pc") && startPc()) g_page = PPc;
    }
    setupView(g_game.view, "Pick the game on the left and press Scan game. It reads the game's memory, DLLs, threads, launch options, open "
                           "files and loaded classes. Nothing is injected or changed. Takes about 10-60 seconds.");
    setupView(g_pc.view, "Press Scan PC. It reads program traces left in Windows services' memory, the DNS cache, connected devices "
                         "(DMA cards, programmable boards), mouse software macros, AutoHotkey and jars outside the game. Takes about 30-90 seconds.");
    ui::AppInfo info{ L"Kitty Structure Scanner", "Kitty Structure Scanner", kVersion };
    return ui::run(inst, info, frame);
}

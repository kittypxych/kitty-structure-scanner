#include "report.h"

#include <commdlg.h>

namespace kitty {

static std::string esc(const std::string& s) {
    std::string r;
    r.reserve(s.size() + 16);
    for (char c : s) {
        switch (c) {
        case '&': r += "&amp;"; break;
        case '<': r += "&lt;"; break;
        case '>': r += "&gt;"; break;
        case '"': r += "&quot;"; break;
        default: r += c;
        }
    }
    return r;
}

std::string findingAsText(const Finding& f, const std::string& label) {
    std::string s = "[" + label + "] " + f.title + "\r\n";
    if (f.time) s += "  When:    " + timeText(f.time) + "\r\n";
    if (!f.area.empty()) s += "  Check:   " + f.area + "\r\n";
    if (!f.path.empty()) s += "  Path:    " + f.path + "\r\n";
    if (!f.why.empty()) s += "  Meaning: " + f.why + "\r\n";
    if (!f.verify.empty()) s += "  Verify:  " + f.verify + "\r\n";
    for (auto& [k, v] : f.fields) s += "  " + k + ": " + replaceAll(v, "\n", "\r\n           ") + "\r\n";
    for (auto& n : f.notes) s += "  Note:    " + n + "\r\n";
    return s;
}

std::string reportText(const ReportMeta& m, const std::vector<Finding>& items) {
    std::string s = m.tool + " " + m.version + " - report\r\n";
    s += std::string(60, '=') + "\r\n";
    for (auto& [k, v] : m.info) s += k + ": " + v + "\r\n";
    s += "\r\n";
    for (auto& f : items) s += findingAsText(f, m.label(f)) + "\r\n";
    if (!m.footer.empty()) s += m.footer + "\r\n";
    return s;
}

std::string reportHtml(const ReportMeta& m, const std::vector<Finding>& items) {
    std::string h;
    h += "<!doctype html><html><head><meta charset=\"utf-8\"><title>" + esc(m.tool) + " report</title><style>"
         "body{background:#0c0c0e;color:#e8e8ec;font:14px/1.5 'Segoe UI',sans-serif;margin:0;padding:24px}"
         "h1{font-size:20px;margin:0 0 4px;color:#fff}h1 span{color:#d0303a}"
         ".meta{color:#9a9aa2;margin-bottom:20px}.meta b{color:#cfcfd4;font-weight:600}"
         ".f{background:#151518;border:1px solid #2a1215;border-left:4px solid var(--c);border-radius:6px;padding:12px 14px;margin:10px 0}"
         ".t{font-weight:600;color:#fff}.b{display:inline-block;min-width:84px;text-align:center;font-size:11px;font-weight:700;"
         "letter-spacing:.5px;padding:2px 6px;border-radius:4px;margin-right:8px;background:var(--c);color:#0c0c0e}"
         ".k{color:#8f8f97;display:inline-block;width:72px}.row{margin-top:4px}.d{white-space:pre-wrap;font-family:Consolas,monospace;"
         "font-size:12px;color:#bdbdc4;background:#0f0f11;border-radius:4px;padding:6px 8px;margin-top:6px}"
         ".foot{color:#77777f;margin-top:24px;font-size:12px}</style></head><body>";
    h += "<h1><span>&#9632;</span> " + esc(m.tool) + " <small style=\"color:#77777f;font-size:13px\">" + esc(m.version) + "</small></h1><div class=\"meta\">";
    for (auto& [k, v] : m.info) h += "<b>" + esc(k) + ":</b> " + esc(v) + " &nbsp; ";
    h += "</div>";
    for (auto& f : items) {
        uint32_t c = m.color ? m.color(f) : 0x888888;
        h += fmt("<div class=\"f\" style=\"--c:#%06X\">", c & 0xFFFFFF);
        h += "<div class=\"t\"><span class=\"b\">" + esc(m.label(f)) + "</span>" + esc(f.title) + "</div>";
        if (f.time) h += "<div class=\"row\"><span class=\"k\">When</span>" + esc(timeText(f.time)) + " (" + esc(ageText(f.time)) + ")</div>";
        if (!f.area.empty()) h += "<div class=\"row\"><span class=\"k\">Check</span>" + esc(f.area) + "</div>";
        if (!f.path.empty()) h += "<div class=\"row\"><span class=\"k\">Path</span>" + esc(f.path) + "</div>";
        if (!f.why.empty()) h += "<div class=\"row\"><span class=\"k\">Meaning</span>" + esc(f.why) + "</div>";
        if (!f.verify.empty()) h += "<div class=\"row\"><span class=\"k\">Verify</span>" + esc(f.verify) + "</div>";
        for (auto& n : f.notes) h += "<div class=\"row\"><span class=\"k\">Note</span>" + esc(n) + "</div>";
        if (!f.fields.empty()) {
            std::string d;
            for (auto& [k, v] : f.fields) d += k + ": " + v + "\n";
            h += "<div class=\"d\">" + esc(d) + "</div>";
        }
        h += "</div>";
    }
    if (!m.footer.empty()) h += "<div class=\"foot\">" + esc(m.footer) + "</div>";
    h += "</body></html>";
    return h;
}

std::wstring saveReportDialog(HWND owner, const std::wstring& suggestedName, const ReportMeta& m, const std::vector<Finding>& items) {
    wchar_t file[MAX_PATH] = {};
    wcsncpy(file, suggestedName.c_str(), MAX_PATH - 1);
    OPENFILENAMEW of{ sizeof(of) };
    of.hwndOwner = owner;
    of.lpstrFilter = L"HTML report (*.html)\0*.html\0Text report (*.txt)\0*.txt\0";
    of.lpstrFile = file;
    of.nMaxFile = MAX_PATH;
    of.lpstrDefExt = L"html";
    of.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&of)) return {};
    std::wstring path = file;
    bool txt = of.nFilterIndex == 2 || iends(u8(path), ".txt");
    std::string body = txt ? reportText(m, items) : reportHtml(m, items);
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    DWORD w = 0;
    if (txt) WriteFile(h, "\xEF\xBB\xBF", 3, &w, nullptr);
    BOOL ok = WriteFile(h, body.data(), (DWORD)body.size(), &w, nullptr);
    CloseHandle(h);
    return ok ? path : std::wstring();
}

bool copyToClipboard(HWND owner, const std::string& utf8) {
    std::wstring w = wide(utf8);
    if (!OpenClipboard(owner)) return false;
    EmptyClipboard();
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, (w.size() + 1) * sizeof(wchar_t));
    bool ok = false;
    if (g) {
        memcpy(GlobalLock(g), w.c_str(), (w.size() + 1) * sizeof(wchar_t));
        GlobalUnlock(g);
        ok = SetClipboardData(CF_UNICODETEXT, g) != nullptr;
        if (!ok) GlobalFree(g);
    }
    CloseClipboard();
    return ok;
}

} // namespace kitty

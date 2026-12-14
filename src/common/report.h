#pragma once
#include "kitty.h"

namespace kitty {

struct ReportMeta {
    std::string tool;       // "Kitty Event Scanner"
    std::string version;
    std::vector<std::pair<std::string, std::string>> info;   // PC, user, boot time ...
    std::function<std::string(const Finding&)> label;      // "BAN", "STRONG" ...
    std::function<uint32_t(const Finding&)> color;         // 0xRRGGBB for the HTML badge
    std::string footer;
};

std::string reportText(const ReportMeta& m, const std::vector<Finding>& items);
std::string reportHtml(const ReportMeta& m, const std::vector<Finding>& items);
// Shows a Save dialog (.html or .txt) and writes the report. Returns the saved path or "".
std::wstring saveReportDialog(HWND owner, const std::wstring& suggestedName, const ReportMeta& m, const std::vector<Finding>& items);

std::string findingAsText(const Finding& f, const std::string& label);
bool copyToClipboard(HWND owner, const std::string& utf8);

} // namespace kitty

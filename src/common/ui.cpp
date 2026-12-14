#include "ui.h"
#include "report.h"

#include <imgui_internal.h>
#include <imgui_impl_dx11.h>
#include <imgui_impl_win32.h>

#include <d3d11.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <windowsx.h>

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

namespace kitty::ui {

namespace {

ID3D11Device* g_dev = nullptr;
ID3D11DeviceContext* g_ctx = nullptr;
IDXGISwapChain* g_swap = nullptr;
ID3D11RenderTargetView* g_rtv = nullptr;
HWND g_hwnd = nullptr;
UINT g_resizeW = 0, g_resizeH = 0;
float g_dpi = 1.0f;
float g_titleH = 40.0f;
bool g_overTitleButton = false;
ImFont* g_fonts[6] = {};
std::string g_toast;
double g_toastUntil = 0;

void createRT() {
    ID3D11Texture2D* back = nullptr;
    g_swap->GetBuffer(0, IID_PPV_ARGS(&back));
    if (back) { g_dev->CreateRenderTargetView(back, nullptr, &g_rtv); back->Release(); }
}
void releaseRT() { if (g_rtv) { g_rtv->Release(); g_rtv = nullptr; } }

bool createDevice(HWND hwnd) {
    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hwnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;
    D3D_FEATURE_LEVEL fl;
    const D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };
    HRESULT hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, levels, 2, D3D11_SDK_VERSION, &sd, &g_swap, &g_dev, &fl, &g_ctx);
    if (hr == DXGI_ERROR_UNSUPPORTED)   // no GPU driver (VMs, remote sessions): software rasterizer
        hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, levels, 2, D3D11_SDK_VERSION, &sd, &g_swap, &g_dev, &fl, &g_ctx);
    if (FAILED(hr)) return false;
    createRT();
    return true;
}

void destroyDevice() {
    releaseRT();
    if (g_swap) g_swap->Release();
    if (g_ctx) g_ctx->Release();
    if (g_dev) g_dev->Release();
}

LRESULT CALLBACK wndProc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    if (ImGui_ImplWin32_WndProcHandler(h, msg, wp, lp)) return 1;
    switch (msg) {
    case WM_NCCALCSIZE:
        if (wp) {
            // Remove the standard frame but keep resize borders and snap behaviour.
            if (IsZoomed(h)) {
                auto* p = (NCCALCSIZE_PARAMS*)lp;
                int f = GetSystemMetrics(SM_CXFRAME) + GetSystemMetrics(SM_CXPADDEDBORDER);
                p->rgrc[0].left += f; p->rgrc[0].right -= f;
                p->rgrc[0].top += f; p->rgrc[0].bottom -= f;
            }
            return 0;
        }
        break;
    case WM_NCHITTEST: {
        POINT pt{ GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
        ScreenToClient(h, &pt);
        RECT rc;
        GetClientRect(h, &rc);
        int b = (int)(6 * g_dpi);
        if (!IsZoomed(h)) {
            bool l = pt.x < b, r = pt.x >= rc.right - b, t = pt.y < b, bo = pt.y >= rc.bottom - b;
            if (t && l) return HTTOPLEFT;
            if (t && r) return HTTOPRIGHT;
            if (bo && l) return HTBOTTOMLEFT;
            if (bo && r) return HTBOTTOMRIGHT;
            if (l) return HTLEFT;
            if (r) return HTRIGHT;
            if (t) return HTTOP;
            if (bo) return HTBOTTOM;
        }
        if (pt.y < g_titleH && !g_overTitleButton) return HTCAPTION;
        return HTCLIENT;
    }
    case WM_GETMINMAXINFO: {
        auto* mm = (MINMAXINFO*)lp;
        mm->ptMinTrackSize.x = (LONG)(900 * g_dpi);
        mm->ptMinTrackSize.y = (LONG)(560 * g_dpi);
        return 0;
    }
    case WM_SIZE:
        if (wp != SIZE_MINIMIZED) { g_resizeW = LOWORD(lp); g_resizeH = HIWORD(lp); }
        return 0;
    case WM_SYSCOMMAND:
        if ((wp & 0xfff0) == SC_KEYMENU) return 0;
        break;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

void loadFonts(float scale) {
    ImGuiIO& io = ImGui::GetIO();
    static const ImWchar ranges[] = { 0x0020, 0x024F, 0x0370, 0x03FF, 0x0400, 0x04FF, 0x2010, 0x205E, 0x2190, 0x21FF, 0x2500, 0x25FF, 0x2600, 0x26FF, 0 };
    std::string fonts = u8(windowsDir()) + "\\Fonts\\";
    auto add = [&](const char* file, float px) -> ImFont* {
        std::string p = fonts + file;
        if (!fileExists(wide(p))) return nullptr;
        ImFontConfig cfg;
        cfg.OversampleH = 2;
        cfg.OversampleV = 1;
        return io.Fonts->AddFontFromFileTTF(p.c_str(), px * scale, &cfg, ranges);
    };
    g_fonts[0] = add("segoeui.ttf", 16.0f);
    g_fonts[1] = add("seguisb.ttf", 16.0f);
    if (!g_fonts[1]) g_fonts[1] = add("segoeuib.ttf", 16.0f);
    g_fonts[2] = add("seguisb.ttf", 21.0f);
    if (!g_fonts[2]) g_fonts[2] = add("segoeuib.ttf", 21.0f);
    g_fonts[3] = add("segoeuib.ttf", 30.0f);
    g_fonts[4] = add("consola.ttf", 14.0f);
    g_fonts[5] = add("segoeui.ttf", 13.5f);
    if (!g_fonts[0]) {
        ImFontConfig cfg;
        cfg.SizePixels = 13.0f * scale;
        g_fonts[0] = io.Fonts->AddFontDefault(&cfg);
    }
    for (auto& f : g_fonts) if (!f) f = g_fonts[0];
    io.FontDefault = g_fonts[0];
}

void applyStyle(float scale) {
    ImGuiStyle& s = ImGui::GetStyle();
    s = ImGuiStyle();
    s.WindowPadding = ImVec2(14, 12);
    s.FramePadding = ImVec2(10, 6);
    s.ItemSpacing = ImVec2(8, 7);
    s.ItemInnerSpacing = ImVec2(6, 4);
    s.ScrollbarSize = 11;
    s.GrabMinSize = 10;
    s.WindowBorderSize = 0;
    s.ChildBorderSize = 1;
    s.FrameBorderSize = 0;
    s.PopupBorderSize = 1;
    s.WindowRounding = 0;
    s.ChildRounding = 6;
    s.FrameRounding = 5;
    s.PopupRounding = 6;
    s.ScrollbarRounding = 6;
    s.GrabRounding = 4;
    s.TabRounding = 5;
    s.SelectableTextAlign = ImVec2(0, 0.5f);
    s.ScaleAllSizes(scale);

    ImVec4* c = s.Colors;
    auto v = [](ImU32 u, float a = 1.0f) { ImVec4 x = ImGui::ColorConvertU32ToFloat4(u); x.w = a; return x; };
    c[ImGuiCol_Text] = v(col::Text);
    c[ImGuiCol_TextDisabled] = v(col::Faint);
    c[ImGuiCol_WindowBg] = v(col::Bg);
    c[ImGuiCol_ChildBg] = v(col::Panel);
    c[ImGuiCol_PopupBg] = v(col::Panel2);
    c[ImGuiCol_Border] = v(col::Line);
    c[ImGuiCol_FrameBg] = v(IM_COL32(30, 30, 34, 255));
    c[ImGuiCol_FrameBgHovered] = v(IM_COL32(40, 30, 33, 255));
    c[ImGuiCol_FrameBgActive] = v(IM_COL32(52, 26, 30, 255));
    c[ImGuiCol_TitleBg] = c[ImGuiCol_TitleBgActive] = c[ImGuiCol_TitleBgCollapsed] = v(col::Bg);
    c[ImGuiCol_ScrollbarBg] = v(col::Panel, 0.0f);
    c[ImGuiCol_ScrollbarGrab] = v(IM_COL32(60, 40, 43, 255));
    c[ImGuiCol_ScrollbarGrabHovered] = v(IM_COL32(110, 30, 36, 255));
    c[ImGuiCol_ScrollbarGrabActive] = v(col::Red);
    c[ImGuiCol_CheckMark] = v(col::RedHi);
    c[ImGuiCol_SliderGrab] = v(col::Red);
    c[ImGuiCol_SliderGrabActive] = v(col::RedHi);
    c[ImGuiCol_Button] = v(IM_COL32(34, 34, 39, 255));
    c[ImGuiCol_ButtonHovered] = v(IM_COL32(58, 26, 30, 255));
    c[ImGuiCol_ButtonActive] = v(col::Red);
    c[ImGuiCol_Header] = v(IM_COL32(64, 14, 18, 255));
    c[ImGuiCol_HeaderHovered] = v(IM_COL32(44, 22, 25, 255));
    c[ImGuiCol_HeaderActive] = v(IM_COL32(80, 16, 22, 255));
    c[ImGuiCol_Separator] = v(col::Line);
    c[ImGuiCol_SeparatorHovered] = v(col::Red);
    c[ImGuiCol_SeparatorActive] = v(col::RedHi);
    c[ImGuiCol_ResizeGrip] = v(col::Red, 0.2f);
    c[ImGuiCol_ResizeGripHovered] = v(col::Red, 0.6f);
    c[ImGuiCol_ResizeGripActive] = v(col::RedHi);
    c[ImGuiCol_Tab] = v(IM_COL32(26, 26, 30, 255));
    c[ImGuiCol_TabHovered] = v(IM_COL32(70, 18, 24, 255));
    c[ImGuiCol_TabSelected] = v(IM_COL32(90, 16, 22, 255));
    c[ImGuiCol_TabSelectedOverline] = v(col::RedHi);
    c[ImGuiCol_TableHeaderBg] = v(IM_COL32(26, 26, 30, 255));
    c[ImGuiCol_TableBorderStrong] = v(col::Line);
    c[ImGuiCol_TableBorderLight] = v(IM_COL32(36, 28, 30, 255));
    c[ImGuiCol_TableRowBg] = v(col::Panel, 0.0f);
    c[ImGuiCol_TableRowBgAlt] = v(IM_COL32(255, 255, 255, 255), 0.025f);
    c[ImGuiCol_TextSelectedBg] = v(col::Red, 0.45f);
    c[ImGuiCol_PlotHistogram] = v(col::Red);
    c[ImGuiCol_PlotHistogramHovered] = v(col::RedHi);
    c[ImGuiCol_ModalWindowDimBg] = v(IM_COL32(0, 0, 0, 160));
    c[ImGuiCol_NavHighlight] = v(col::RedHi);
}

// Custom title bar: logo, name, version, minimise / maximise / close.
void titleBar(const AppInfo& info) {
    ImGuiViewport* vp = ImGui::GetMainViewport();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 p0 = vp->Pos, p1 = ImVec2(vp->Pos.x + vp->Size.x, vp->Pos.y + g_titleH);
    dl->AddRectFilled(p0, p1, IM_COL32(8, 8, 10, 255));
    dl->AddLine(ImVec2(p0.x, p1.y - 1), ImVec2(p1.x, p1.y - 1), col::Line);
    float s = g_dpi;
    drawLogo(dl, ImVec2(p0.x + 24 * s, p0.y + g_titleH * 0.5f), 20 * s);
    ImGui::PushFont(font(Font::Bold));
    dl->AddText(ImVec2(p0.x + 44 * s, p0.y + (g_titleH - ImGui::GetFontSize()) * 0.5f), col::Text, info.name.c_str());
    float nameW = ImGui::CalcTextSize(info.name.c_str()).x;
    ImGui::PopFont();
    ImGui::PushFont(font(Font::Small));
    dl->AddText(ImVec2(p0.x + 52 * s + nameW, p0.y + (g_titleH - ImGui::GetFontSize()) * 0.5f + 1), col::Faint, (info.version + "   by pxych").c_str());
    ImGui::PopFont();

    float bw = 46 * s;
    g_overTitleButton = false;
    const char* ids[3] = { "##min", "##max", "##close" };
    for (int i = 0; i < 3; i++) {
        ImVec2 a(p1.x - bw * (3 - i), p0.y), b(a.x + bw, p1.y - 1);
        ImGui::SetCursorScreenPos(a);
        ImGui::InvisibleButton(ids[i], ImVec2(bw, g_titleH - 1));
        bool hov = ImGui::IsItemHovered();
        if (hov) g_overTitleButton = true;
        if (hov) dl->AddRectFilled(a, b, i == 2 ? col::Red : IM_COL32(40, 40, 45, 255));
        ImVec2 c((a.x + b.x) * 0.5f, (a.y + b.y) * 0.5f);
        float r = 5 * s;
        ImU32 ic = hov ? col::Text : col::Dim;
        if (i == 0) dl->AddLine(ImVec2(c.x - r, c.y), ImVec2(c.x + r, c.y), ic, s);
        if (i == 1) {
            if (IsZoomed(g_hwnd)) {
                dl->AddRect(ImVec2(c.x - r + 2 * s, c.y - r), ImVec2(c.x + r, c.y + r - 2 * s), ic, 0, 0, s);
                dl->AddRectFilled(ImVec2(c.x - r, c.y - r + 2 * s), ImVec2(c.x + r - 2 * s, c.y + r), hov ? IM_COL32(40, 40, 45, 255) : IM_COL32(8, 8, 10, 255));
                dl->AddRect(ImVec2(c.x - r, c.y - r + 2 * s), ImVec2(c.x + r - 2 * s, c.y + r), ic, 0, 0, s);
            } else {
                dl->AddRect(ImVec2(c.x - r, c.y - r), ImVec2(c.x + r, c.y + r), ic, 0, 0, s);
            }
        }
        if (i == 2) {
            dl->AddLine(ImVec2(c.x - r, c.y - r), ImVec2(c.x + r, c.y + r), ic, s);
            dl->AddLine(ImVec2(c.x - r, c.y + r), ImVec2(c.x + r, c.y - r), ic, s);
        }
        if (ImGui::IsItemClicked()) {
            if (i == 0) ShowWindow(g_hwnd, SW_MINIMIZE);
            if (i == 1) ShowWindow(g_hwnd, IsZoomed(g_hwnd) ? SW_RESTORE : SW_MAXIMIZE);
            if (i == 2) PostMessageW(g_hwnd, WM_CLOSE, 0, 0);
        }
    }
    // Double-click on the bar toggles maximise (Windows does this for HTCAPTION already).
    ImGui::SetCursorScreenPos(ImVec2(p0.x, p1.y));
}

} // namespace

HWND window() { return g_hwnd; }
float dpi() { return g_dpi; }
ImFont* font(Font f) { return g_fonts[(int)f]; }

int run(HINSTANCE inst, const AppInfo& info, const std::function<void()>& frame) {
    ImGui_ImplWin32_EnableDpiAwareness();
    WNDCLASSEXW wc{ sizeof(wc) };
    wc.style = CS_CLASSDC;
    wc.lpfnWndProc = wndProc;
    wc.hInstance = inst;
    wc.hIcon = LoadIconW(inst, MAKEINTRESOURCEW(info.iconResource));
    wc.hIconSm = wc.hIcon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = L"KittyToolWindow";
    RegisterClassExW(&wc);

    POINT origin{ 0, 0 };
    HMONITOR mon = MonitorFromPoint(origin, MONITOR_DEFAULTTOPRIMARY);
    g_dpi = ImGui_ImplWin32_GetDpiScaleForMonitor(mon);
    if (g_dpi < 1.0f) g_dpi = 1.0f;
    MONITORINFO mi{ sizeof(mi) };
    GetMonitorInfoW(mon, &mi);
    int sw = mi.rcWork.right - mi.rcWork.left, sh = mi.rcWork.bottom - mi.rcWork.top;
    int w = std::min((int)(info.width * g_dpi), sw - 40), h = std::min((int)(info.height * g_dpi), sh - 40);

    g_hwnd = CreateWindowExW(0, wc.lpszClassName, info.windowTitle.c_str(), WS_OVERLAPPEDWINDOW,
                             mi.rcWork.left + (sw - w) / 2, mi.rcWork.top + (sh - h) / 2, w, h, nullptr, nullptr, inst, nullptr);
    if (!g_hwnd) return 1;
    MARGINS m{ 0, 0, 1, 0 };
    DwmExtendFrameIntoClientArea(g_hwnd, &m);
    BOOL dark = TRUE;
    DwmSetWindowAttribute(g_hwnd, 20 /*DWMWA_USE_IMMERSIVE_DARK_MODE*/, &dark, sizeof(dark));
    SetWindowPos(g_hwnd, nullptr, 0, 0, 0, 0, SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER);

    if (!createDevice(g_hwnd)) {
        MessageBoxW(nullptr, L"Could not start Direct3D 11. Update the graphics driver and try again.", info.windowTitle.c_str(), MB_ICONERROR);
        return 1;
    }
    ShowWindow(g_hwnd, SW_SHOWDEFAULT);
    UpdateWindow(g_hwnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;   // nothing written next to the exe
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    loadFonts(g_dpi);
    applyStyle(g_dpi);
    g_titleH = 40 * g_dpi;
    ImGui_ImplWin32_Init(g_hwnd);
    ImGui_ImplDX11_Init(g_dev, g_ctx);

    bool done = false;
    while (!done) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) done = true;
        }
        if (done) break;
        if (IsIconic(g_hwnd)) { Sleep(50); continue; }
        if (g_resizeW) {
            releaseRT();
            g_swap->ResizeBuffers(0, g_resizeW, g_resizeH, DXGI_FORMAT_UNKNOWN, 0);
            g_resizeW = g_resizeH = 0;
            createRT();
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        ImGuiViewport* vp = ImGui::GetMainViewport();
        ImGui::SetNextWindowPos(vp->Pos);
        ImGui::SetNextWindowSize(vp->Size);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
        ImGui::Begin("##root", nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoBringToFrontOnFocus |
                                            ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
        ImGui::PopStyleVar();
        titleBar(info);
        float pad = 16 * g_dpi;
        ImGui::SetCursorScreenPos(ImVec2(vp->Pos.x + pad, vp->Pos.y + g_titleH + pad * 0.75f));
        ImGui::BeginChild("##content", ImVec2(vp->Size.x - pad * 2, vp->Size.y - g_titleH - pad * 1.5f), ImGuiChildFlags_None,
                          ImGuiWindowFlags_NoBackground | ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);
        frame();
        ImGui::EndChild();

        if (!g_toast.empty() && ImGui::GetTime() < g_toastUntil) {
            ImGui::PushFont(font(Font::Body));
            ImVec2 ts = ImGui::CalcTextSize(g_toast.c_str());
            ImVec2 a(vp->Pos.x + (vp->Size.x - ts.x) * 0.5f - 14 * g_dpi, vp->Pos.y + vp->Size.y - 56 * g_dpi);
            ImVec2 b(a.x + ts.x + 28 * g_dpi, a.y + ts.y + 16 * g_dpi);
            ImDrawList* fg = ImGui::GetForegroundDrawList();
            fg->AddRectFilled(a, b, IM_COL32(30, 30, 34, 245), 6 * g_dpi);
            fg->AddRect(a, b, col::Red, 6 * g_dpi);
            fg->AddText(ImVec2(a.x + 14 * g_dpi, a.y + 8 * g_dpi), col::Text, g_toast.c_str());
            ImGui::PopFont();
        }
        ImGui::End();

        ImGui::Render();
        const float clear[4] = { 11 / 255.f, 11 / 255.f, 13 / 255.f, 1 };
        g_ctx->OMSetRenderTargets(1, &g_rtv, nullptr);
        g_ctx->ClearRenderTargetView(g_rtv, clear);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        HRESULT hr = g_swap->Present(1, 0);
        if (hr == DXGI_STATUS_OCCLUDED) Sleep(16);
    }

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    destroyDevice();
    DestroyWindow(g_hwnd);
    UnregisterClassW(wc.lpszClassName, inst);
    return 0;
}

// ---------------------------------------------------------------- widgets

void drawLogo(ImDrawList* dl, ImVec2 c, float size, ImU32 color) {
    // Cat head: two ears and a rounded face, eyes cut out in the background colour.
    float r = size * 0.42f;
    ImVec2 face(c.x, c.y + size * 0.08f);
    dl->AddTriangleFilled(ImVec2(face.x - r * 0.95f, face.y - r * 0.25f), ImVec2(face.x - r * 0.85f, face.y - r * 1.35f), ImVec2(face.x - r * 0.2f, face.y - r * 0.8f), color);
    dl->AddTriangleFilled(ImVec2(face.x + r * 0.95f, face.y - r * 0.25f), ImVec2(face.x + r * 0.85f, face.y - r * 1.35f), ImVec2(face.x + r * 0.2f, face.y - r * 0.8f), color);
    dl->AddCircleFilled(face, r, color, 32);
    ImU32 eye = IM_COL32(8, 8, 10, 255);
    float ey = face.y - r * 0.05f, ex = r * 0.38f;
    dl->AddEllipseFilled(ImVec2(face.x - ex, ey), ImVec2(r * 0.13f, r * 0.2f), eye);
    dl->AddEllipseFilled(ImVec2(face.x + ex, ey), ImVec2(r * 0.13f, r * 0.2f), eye);
    dl->AddTriangleFilled(ImVec2(face.x - r * 0.1f, face.y + r * 0.28f), ImVec2(face.x + r * 0.1f, face.y + r * 0.28f), ImVec2(face.x, face.y + r * 0.4f), eye);
}

bool button(const char* label, ImVec2 size, bool primary, bool enabled) {
    if (!enabled) ImGui::BeginDisabled();
    if (primary) {
        ImGui::PushStyleColor(ImGuiCol_Button, ImGui::ColorConvertU32ToFloat4(col::Red));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImGui::ColorConvertU32ToFloat4(col::RedHi));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImGui::ColorConvertU32ToFloat4(IM_COL32(150, 18, 26, 255)));
        ImGui::PushFont(font(Font::Bold));
    }
    bool r = ImGui::Button(label, size);
    if (primary) { ImGui::PopFont(); ImGui::PopStyleColor(3); }
    if (!enabled) ImGui::EndDisabled();
    return r && enabled;
}

void badge(const char* text, ImU32 color, float minWidth) {
    ImGui::PushFont(font(Font::Small));
    ImVec2 ts = ImGui::CalcTextSize(text);
    float s = g_dpi;
    float w = std::max(ts.x + 12 * s, minWidth);
    ImVec2 p = ImGui::GetCursorScreenPos();
    float h = ts.y + 4 * s;
    float lineH = ImGui::GetTextLineHeight();
    ImGui::PopFont();
    float y = p.y + std::max(0.0f, (ImGui::GetTextLineHeight() - h) * 0.5f);
    (void)lineH;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec4 cv = ImGui::ColorConvertU32ToFloat4(color);
    dl->AddRectFilled(ImVec2(p.x, y), ImVec2(p.x + w, y + h), ImGui::ColorConvertFloat4ToU32(ImVec4(cv.x, cv.y, cv.z, 0.18f)), 4 * s);
    dl->AddRect(ImVec2(p.x, y), ImVec2(p.x + w, y + h), ImGui::ColorConvertFloat4ToU32(ImVec4(cv.x, cv.y, cv.z, 0.55f)), 4 * s);
    ImGui::PushFont(font(Font::Small));
    dl->AddText(ImVec2(p.x + (w - ts.x) * 0.5f, y + 2 * s), color, text);
    ImGui::PopFont();
    ImGui::Dummy(ImVec2(w, std::max(h, ImGui::GetTextLineHeight())));
}

void sectionLabel(const char* text) {
    ImGui::PushFont(font(Font::Small));
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(col::RedHi));
    ImGui::TextUnformatted(text);
    ImGui::PopStyleColor();
    ImGui::PopFont();
}

void wrapped(const std::string& s, ImU32 color) {
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(color));
    ImGui::PushTextWrapPos(0.0f);
    ImGui::TextUnformatted(s.c_str(), s.c_str() + s.size());
    ImGui::PopTextWrapPos();
    ImGui::PopStyleColor();
}

void tooltip(const char* text) {
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayShort)) {
        ImGui::BeginTooltip();
        ImGui::PushTextWrapPos(380 * g_dpi);
        ImGui::TextUnformatted(text);
        ImGui::PopTextWrapPos();
        ImGui::EndTooltip();
    }
}

void openInExplorer(const std::string& path) {
    std::wstring p = wide(path);
    if (fileExists(p)) {
        std::wstring args = L"/select,\"" + p + L"\"";
        ShellExecuteW(nullptr, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
        return;
    }
    size_t s = p.find_last_of(L'\\');
    while (s != std::wstring::npos && !dirExists(p.substr(0, s))) s = p.find_last_of(L'\\', s - 1);
    if (s != std::wstring::npos) ShellExecuteW(nullptr, L"open", p.substr(0, s).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    else toast("That file no longer exists.");
}

void openUrl(const char* url) {
    ShellExecuteW(nullptr, L"open", wide(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

void toast(const std::string& text) {
    g_toast = text;
    g_toastUntil = ImGui::GetTime() + 2.5;
}

// ---------------------------------------------------------------- findings view

void FindingsView::refilter() {
    visible_.clear();
    std::string q = lower(trim(search_));
    for (int i = 0; i < (int)items_.size(); i++) {
        const Finding& f = items_[i];
        if (!sevOn_[(int)f.sev]) continue;
        if (!showRoutine_ && isRoutine && isRoutine(f)) continue;
        if (!q.empty()) {
            std::string hay = lower(f.title + "\n" + f.why + "\n" + f.path + "\n" + f.area);
            for (auto& [k, v] : f.fields) hay += "\n" + lower(v);
            if (hay.find(q) == std::string::npos) continue;
        }
        visible_.push_back(i);
    }
    if (selected_ >= 0 && std::find(visible_.begin(), visible_.end(), selected_) == visible_.end()) selected_ = -1;
    if (selected_ < 0 && !visible_.empty()) selected_ = visible_[0];
}

void FindingsView::draw(const FindingList& list, ImVec2 size) {
    float s = g_dpi;
    if (list.version() != ver_) {
        std::string selTitle = selected_ >= 0 && selected_ < (int)items_.size() ? items_[selected_].title : "";
        items_ = list.sorted();
        ver_ = list.version();
        selected_ = -1;
        for (int i = 0; i < (int)items_.size(); i++) if (items_[i].title == selTitle) { selected_ = i; break; }
        dirty_ = true;
    }
    if (lastSearch_ != search_ || lastRoutine_ != showRoutine_) { dirty_ = true; lastSearch_ = search_; lastRoutine_ = showRoutine_; }
    if (dirty_) { refilter(); dirty_ = false; }

    // Filter row: one chip per severity with its count.
    int counts[4] = {};
    for (auto& f : items_) if (showRoutine_ || !isRoutine || !isRoutine(f)) counts[(int)f.sev]++;
    for (int sv = 3; sv >= 0; sv--) {
        if (sv < (int)sevNames.size() && !sevNames[sv].empty()) {
            Finding probe;
            probe.sev = (Sev)sv;
            probe.score = sv == 0 ? 2 : 4;
            ImU32 c = color ? color(probe) : col::Dim;
            std::string label = fmt("%s  %d###chip%d", sevNames[sv].c_str(), counts[sv], sv);
            ImVec4 cv = ImGui::ColorConvertU32ToFloat4(c);
            ImGui::PushStyleColor(ImGuiCol_Button, sevOn_[sv] ? ImVec4(cv.x, cv.y, cv.z, 0.22f) : ImGui::ColorConvertU32ToFloat4(IM_COL32(26, 26, 30, 255)));
            ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImVec4(cv.x, cv.y, cv.z, 0.35f));
            ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImVec4(cv.x, cv.y, cv.z, 0.5f));
            ImGui::PushStyleColor(ImGuiCol_Text, sevOn_[sv] ? cv : ImGui::ColorConvertU32ToFloat4(col::Faint));
            ImGui::PushFont(font(Font::Bold));
            if (ImGui::Button(label.c_str())) { sevOn_[sv] = !sevOn_[sv]; dirty_ = true; }
            ImGui::PopFont();
            ImGui::PopStyleColor(4);
            tooltip("Click to show / hide this level.");
            ImGui::SameLine();
        }
    }
    ImGui::SameLine(0, 14 * s);
    ImGui::Checkbox("Show routine entries", &showRoutine_);
    tooltip("Routine entries are normal activity (services starting, logons, Windows tasks). They are hidden so the important things stand out. Tick this to see the full timeline.");
    ImGui::SameLine();
    float searchW = std::max(160 * s, ImGui::GetContentRegionAvail().x);
    ImGui::SetNextItemWidth(searchW);
    ImGui::InputTextWithHint("##search", "Search titles, paths, details...", search_, sizeof(search_));

    float listW = std::floor(size.x * 0.46f);
    float h = size.y - ImGui::GetFrameHeightWithSpacing() - 4 * s;

    ImGui::BeginChild("##list", ImVec2(listW, h), ImGuiChildFlags_Borders, 0);
    if (items_.empty() || visible_.empty()) {
        ImGui::Dummy(ImVec2(0, 20 * s));
        ImGui::Indent(14 * s);
        wrapped(items_.empty() ? emptyText : "Nothing matches the current filter.", col::Dim);
        ImGui::Unindent(14 * s);
    } else {
        ImGuiListClipper clip;
        float rowH = 44 * s;
        clip.Begin((int)visible_.size(), rowH);
        ImDrawList* dl = ImGui::GetWindowDrawList();
        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; r++) {
                int idx = visible_[r];
                const Finding& f = items_[idx];
                ImGui::PushID(idx);
                ImVec2 p = ImGui::GetCursorScreenPos();
                float w = ImGui::GetContentRegionAvail().x;
                bool sel = idx == selected_;
                if (ImGui::Selectable("##row", sel, ImGuiSelectableFlags_AllowOverlap, ImVec2(w, rowH - 4 * s))) selected_ = idx;
                ImU32 c = color ? color(f) : col::Dim;
                dl->AddRectFilled(ImVec2(p.x, p.y + 3 * s), ImVec2(p.x + 3 * s, p.y + rowH - 7 * s), c, 2 * s);
                std::string lab = label ? label(f) : "";
                ImGui::PushFont(font(Font::Small));
                ImVec2 ls = ImGui::CalcTextSize(lab.c_str());
                dl->AddText(ImVec2(p.x + 12 * s, p.y + 4 * s), c, lab.c_str());
                std::string meta = f.time ? timeText(f.time) : "";
                if (!f.area.empty()) meta = meta.empty() ? f.area : meta + "   " + f.area;
                float metaX = p.x + 12 * s + ls.x + 10 * s;
                dl->PushClipRect(ImVec2(metaX, p.y), ImVec2(p.x + w - 6 * s, p.y + rowH), true);
                dl->AddText(ImVec2(metaX, p.y + 4 * s), col::Faint, meta.c_str());
                dl->PopClipRect();
                ImGui::PopFont();
                dl->PushClipRect(ImVec2(p.x + 12 * s, p.y), ImVec2(p.x + w - 6 * s, p.y + rowH), true);
                dl->AddText(font(Font::Body), font(Font::Body)->FontSize, ImVec2(p.x + 12 * s, p.y + 20 * s), f.sev >= Sev::Suspicious ? col::Text : IM_COL32(205, 205, 212, 255), f.title.c_str());
                dl->PopClipRect();
                ImGui::PopID();
            }
        }
        if (ImGui::IsWindowFocused() && !visible_.empty()) {
            auto it = std::find(visible_.begin(), visible_.end(), selected_);
            int pos = it == visible_.end() ? 0 : (int)(it - visible_.begin());
            if (ImGui::IsKeyPressed(ImGuiKey_DownArrow) && pos + 1 < (int)visible_.size()) selected_ = visible_[pos + 1];
            if (ImGui::IsKeyPressed(ImGuiKey_UpArrow) && pos > 0) selected_ = visible_[pos - 1];
        }
    }
    ImGui::EndChild();

    ImGui::SameLine(0, 10 * s);
    ImGui::BeginChild("##detail", ImVec2(0, h), ImGuiChildFlags_Borders, 0);
    if (selected_ >= 0 && selected_ < (int)items_.size()) drawDetail(items_[selected_]);
    else {
        ImGui::Dummy(ImVec2(0, 20 * s));
        wrapped("Select an entry on the left to see what it means and how to check it yourself.", col::Dim);
    }
    ImGui::EndChild();
}

void FindingsView::drawDetail(const Finding& f) {
    float s = g_dpi;
    ImU32 c = color ? color(f) : col::Dim;
    std::string lab = label ? label(f) : "";
    ImGui::Dummy(ImVec2(0, 2 * s));
    badge(lab.c_str(), c, 90 * s);
    ImGui::PushFont(font(Font::Title));
    wrapped(f.title);
    ImGui::PopFont();
    if (f.time) {
        ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(col::Dim));
        ImGui::Text("%s  (%s)", timeText(f.time).c_str(), ageText(f.time).c_str());
        ImGui::PopStyleColor();
    }
    if (!f.area.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(col::Faint));
        ImGui::Text("Check: %s", f.area.c_str());
        ImGui::PopStyleColor();
    }
    ImGui::Dummy(ImVec2(0, 6 * s));

    if (!f.why.empty()) {
        sectionLabel("WHAT THIS MEANS");
        wrapped(f.why);
        ImGui::Dummy(ImVec2(0, 6 * s));
    }
    if (!f.verify.empty()) {
        sectionLabel("HOW TO CHECK IT YOURSELF");
        wrapped(f.verify, IM_COL32(214, 214, 220, 255));
        ImGui::Dummy(ImVec2(0, 6 * s));
    }
    for (auto& n : f.notes) {
        ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(col::Yellow));
        ImGui::PushTextWrapPos(0);
        ImGui::TextUnformatted(("> " + n).c_str());
        ImGui::PopTextWrapPos();
        ImGui::PopStyleColor();
    }
    if (!f.path.empty()) {
        sectionLabel("FILE");
        ImGui::PushFont(font(Font::Mono));
        wrapped(f.path, IM_COL32(210, 210, 216, 255));
        ImGui::PopFont();
        if (button("Show in Explorer")) openInExplorer(f.path);
        ImGui::SameLine();
        if (button("Copy path")) { copyToClipboard(g_hwnd, f.path); toast("Path copied."); }
        ImGui::Dummy(ImVec2(0, 6 * s));
    }
    if (!f.fields.empty()) {
        sectionLabel("DETAILS");
        if (ImGui::BeginTable("##fields", 2, ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_SizingFixedFit)) {
            ImGui::TableSetupColumn("k", ImGuiTableColumnFlags_WidthFixed, 130 * s);
            ImGui::TableSetupColumn("v", ImGuiTableColumnFlags_WidthStretch);
            for (auto& [k, v] : f.fields) {
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(col::Dim));
                ImGui::PushTextWrapPos(ImGui::GetCursorPosX() + 126 * s);
                ImGui::TextUnformatted(k.c_str());
                ImGui::PopTextWrapPos();
                ImGui::PopStyleColor();
                ImGui::TableSetColumnIndex(1);
                ImGui::PushFont(font(Font::Mono));
                std::string vv = v.size() > 6000 ? v.substr(0, 6000) + "\n... (cut, full text in the exported report)" : v;
                wrapped(vv, IM_COL32(205, 205, 212, 255));
                ImGui::PopFont();
            }
            ImGui::EndTable();
        }
    }
    ImGui::Dummy(ImVec2(0, 8 * s));
    if (button("Copy this entry")) { copyToClipboard(g_hwnd, findingAsText(f, lab)); toast("Copied to clipboard."); }
}

} // namespace kitty::ui

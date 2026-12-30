// SPDX-License-Identifier: MIT
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#include <pal4mods/host.h>

namespace {

const Pal4ModHostV1* g_host = nullptr;

// ============================================================================
// Dual Logging (PAL4Mods host->log + pal4_4party_mod.log in game directory)
// ============================================================================
CRITICAL_SECTION g_log_cs;
bool g_log_cs_ready = false;
HANDLE g_log_file = INVALID_HANDLE_VALUE;

void InitFileLogger() {
    if (!g_log_cs_ready) {
        InitializeCriticalSection(&g_log_cs);
        g_log_cs_ready = true;
    }
    if (g_log_file != INVALID_HANDLE_VALUE) return;

    char log_path[MAX_PATH] = {};
    DWORD n = GetModuleFileNameA(nullptr, log_path, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        char* slash = strrchr(log_path, '\\');
        if (slash) {
            lstrcpynA(slash + 1, "pal4_4party_mod.log",
                      static_cast<int>(MAX_PATH - (slash + 1 - log_path)));
        } else {
            lstrcpynA(log_path, "pal4_4party_mod.log", MAX_PATH);
        }
        g_log_file = CreateFileA(
            log_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
}

void LogMsg(uint32_t level, const char* fmt, ...) {
    char msg[768];
    va_list ap;
    va_start(ap, fmt);
    _vsnprintf_s(msg, sizeof(msg), _TRUNCATE, fmt, ap);
    va_end(ap);

    if (g_host && g_host->log) {
        g_host->log(g_host->context, level, msg);
    }

    if (g_log_file != INVALID_HANDLE_VALUE && g_log_cs_ready) {
        EnterCriticalSection(&g_log_cs);
        SYSTEMTIME st = {};
        GetLocalTime(&st);
        char line[1024];
        int n = wsprintfA(line, "[%02u:%02u:%02u.%03u][TID:%lu] %s\r\n",
                          st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
                          GetCurrentThreadId(), msg);
        DWORD written = 0;
        WriteFile(g_log_file, line, static_cast<DWORD>(n), &written, nullptr);
        FlushFileBuffers(g_log_file);
        LeaveCriticalSection(&g_log_cs);
    }
}

// ============================================================================
// PE Section, IAT & AOB Scanner
// ============================================================================
struct SectionRange {
    uintptr_t start = 0;
    size_t size = 0;
};

bool GetExeSection(const char* sec_name, SectionRange* out) {
    HMODULE base = GetModuleHandleA(nullptr);
    if (!base) return false;
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(
        reinterpret_cast<const BYTE*>(base) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        char name[9] = {};
        memcpy(name, sec->Name, 8);
        if (_stricmp(name, sec_name) == 0) {
            if (out) {
                out->start = reinterpret_cast<uintptr_t>(base) + sec->VirtualAddress;
                out->size = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
            }
            return true;
        }
    }
    return false;
}

uintptr_t FindExeIatSlot(const char* target_dll, const char* target_func) {
    HMODULE base = GetModuleHandleA(nullptr);
    if (!base) return 0;
    const BYTE* img = reinterpret_cast<const BYTE*>(base);
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(img);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(img + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;

    DWORD imp_rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!imp_rva) return 0;

    auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(img + imp_rva);
    for (; desc->Name; ++desc) {
        const char* dll_name = reinterpret_cast<const char*>(img + desc->Name);
        if (_stricmp(dll_name, target_dll) != 0) continue;

        auto* orig = reinterpret_cast<const IMAGE_THUNK_DATA32*>(
            img + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk));
        auto* iat = reinterpret_cast<const IMAGE_THUNK_DATA32*>(img + desc->FirstThunk);
        for (; orig->u1.AddressOfData; ++orig, ++iat) {
            if (IMAGE_SNAP_BY_ORDINAL32(orig->u1.Ordinal)) continue;
            auto* ibn = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(img + orig->u1.AddressOfData);
            if (strcmp(reinterpret_cast<const char*>(ibn->Name), target_func) == 0) {
                return reinterpret_cast<uintptr_t>(&iat->u1.Function);
            }
        }
    }
    return 0;
}

uintptr_t FindPatternRange(uintptr_t start, size_t size, const int* pat, size_t pat_len) {
    if (!start || size < pat_len || pat_len == 0) return 0;
    const BYTE* base = reinterpret_cast<const BYTE*>(start);
    size_t limit = size - pat_len;
    size_t first_idx = 0;
    while (first_idx < pat_len && pat[first_idx] < 0) ++first_idx;
    if (first_idx == pat_len) return 0;
    BYTE first_byte = static_cast<BYTE>(pat[first_idx]);

    for (size_t i = 0; i <= limit; ++i) {
        if (base[i + first_idx] != first_byte) continue;
        bool ok = true;
        for (size_t j = 0; j < pat_len; ++j) {
            if (pat[j] >= 0 && base[i + j] != static_cast<BYTE>(pat[j])) {
                ok = false;
                break;
            }
        }
        if (ok) return start + i;
    }
    return 0;
}

uintptr_t FindDwordInRange(uintptr_t start, size_t size, DWORD value) {
    if (!start || size < sizeof(DWORD)) return 0;
    size_t count = size / sizeof(DWORD);
    const DWORD* ptr = reinterpret_cast<const DWORD*>(start);
    for (size_t i = 0; i < count; ++i) {
        if (ptr[i] == value) {
            return start + i * sizeof(DWORD);
        }
    }
    return 0;
}

// ============================================================================
// Dynamically Resolved Game Addresses
// ============================================================================
struct ResolvedAddrs {
    uintptr_t vtable_combat_update = 0;
    uintptr_t iat_render_gui = 0;

    uintptr_t fn_get_frame_mgr = 0;
    uintptr_t fn_get_hint_wnd = 0;
    uintptr_t fn_show_hint = 0;

    uintptr_t patch_on_player_added_1 = 0;
    uintptr_t patch_on_player_added_2 = 0;
    uintptr_t patch_atb_slot = 0;
    uintptr_t patch_autosub_slot = 0;

    uintptr_t fn_formation_pos = 0;
    uintptr_t data_default_vec3 = 0;
    uintptr_t data_formation_3p = 0;

    uintptr_t fn_combat_main_wnd = 0;
    uintptr_t fn_combat_role_state = 0;
    uintptr_t data_flash_byte = 0;
    uintptr_t data_cfg_screen = 0;

    uintptr_t fn_get_actor_mgr = 0;
    uintptr_t fn_get_by_slot = 0;
    uintptr_t fn_get_role_portrait = 0;
    uintptr_t fn_buff_iter1 = 0;
    uintptr_t fn_buff_iter2 = 0;

    uintptr_t fn_dlmalloc_sys_alloc = 0;
    uintptr_t fn_dlmalloc_systrim = 0;
};

ResolvedAddrs g_addr;

DWORD g_ret_combat_main_wnd = 0;
DWORD g_ret_combat_role_state = 0;
DWORD g_ret_dlmalloc_sys_alloc = 0;

DWORD g_orig_combat_update = 0;
DWORD g_orig_render_gui = 0;
void* g_combat_main_wnd = nullptr;
void* g_combat_role_state_wnd = nullptr;

bool g_logged_first_render_gui = false;
bool g_logged_first_combat = false;
bool g_logged_4th_hero_active = false;

__declspec(naked) void CaptureCombatMainWndHook() {
    __asm {
        mov dword ptr [g_combat_main_wnd], ecx
        sub esp, 8
        push esi
        mov esi, ecx
        jmp dword ptr [g_ret_combat_main_wnd]
    }
}

__declspec(naked) void CaptureCombatRoleStateWndHook() {
    __asm {
        mov dword ptr [g_combat_role_state_wnd], ecx
        sub esp, 0x160
        jmp dword ptr [g_ret_combat_role_state]
    }
}

__declspec(naked) void FixDlmallocSysAllocHook() {
    __asm {
        cmp edi, ecx
        jb  clamp_size
        sub edi, ecx
        mov eax, dword ptr [esp + 0x34]
        add eax, 0x00100000
        cmp edi, eax
        ja  clamp_size
        mov eax, dword ptr [esp + 0x10]
        jmp dword ptr [g_ret_dlmalloc_sys_alloc]
    clamp_size:
        mov edi, dword ptr [esp + 0x34]
        add edi, ebx
        sub edi, ecx
        xor ebp, ebp
        mov eax, dword ptr [esp + 0x10]
        jmp dword ptr [g_ret_dlmalloc_sys_alloc]
    }
}

// ---- Toggleable 3-person / 4-person party mode ----
bool g_party_4_desired = true;
bool g_party_4_applied = false;
bool g_in_combat_now = false;
DWORD g_last_combat_tick = 0;
char g_ini_path[MAX_PATH] = {};

struct Vec3 { float x, y, z; };
alignas(16) const Vec3 kFourPartyPos[4] = {
    {-92.0f, 0.0f, 176.0f},
    {-30.0f, 0.0f, 158.0f},
    { 30.0f, 0.0f, 158.0f},
    { 92.0f, 0.0f, 176.0f},
};

// GBK-encoded strings
const char kBtnText4Gbk[] = "\xb3\xf6\xd5\xbd\xa3\xba" "4" "\xc8\xcb";
const char kBtnText3Gbk[] = "\xb3\xf6\xd5\xbd\xa3\xba" "3" "\xc8\xcb";
const char kHint4Gbk[] = "\xb3\xf6\xd5\xbd\xc8\xcb\xca\xfd\xa3\xba" "4" "\xc8\xcb";
const char kHint3Gbk[] = "\xb3\xf6\xd5\xbd\xc8\xcb\xca\xfd\xa3\xba" "3" "\xc8\xcb\xa3\xa8\xd4\xad\xb0\xe6\xa3\xa9";
const char kHint4NextGbk[] = "\xb3\xf6\xd5\xbd\xc8\xcb\xca\xfd\xa3\xba" "4" "\xc8\xcb\xa3\xa8\xcf\xc2\xb3\xa1\xd5\xbd\xb6\xb7\xc9\xfa\xd0\xa7\xa3\xa9";
const char kHint3NextGbk[] = "\xb3\xf6\xd5\xbd\xc8\xcb\xca\xfd\xa3\xba" "3" "\xc8\xcb\xa3\xa8\xcf\xc2\xb3\xa1\xd5\xbd\xb6\xb7\xc9\xfa\xd0\xa7\xa3\xa9";

// ---- XInput ----
struct XInputGamepad {
    WORD wButtons;
    BYTE bLeftTrigger;
    BYTE bRightTrigger;
    SHORT sThumbLX;
    SHORT sThumbLY;
    SHORT sThumbRX;
    SHORT sThumbRY;
};
struct XInputState {
    DWORD dwPacketNumber;
    XInputGamepad Gamepad;
};
using XInputGetStateFn = DWORD(WINAPI*)(DWORD, XInputState*);

// ---- CEGUI 0.4/0.5 ABI bindings ----
struct CeguiUDim { float scale; float offset; };
struct CeguiUVector2 { CeguiUDim x; CeguiUDim y; };
struct CeguiVector2 { float x; float y; };
struct OpaqueCeguiString { char storage[160]; };

using WmGetSingletonPtrFn = void*(__cdecl*)();
using WmIsWindowPresentFn = bool(__thiscall*)(void*, const void*);
using WmGetWindowFn = void*(__thiscall*)(void*, const void*);
using WmCreateWindowFn = void*(__thiscall*)(void*, const void*, const void*);
using McGetSingletonPtrFn = void*(__cdecl*)();
using McGetPositionFn = CeguiVector2*(__thiscall*)(void*, CeguiVector2*);
using WinAddChildFn = void(__thiscall*)(void*, void*);
using WinSetPropertyFn = void(__thiscall*)(void*, const void*, const void*);
using WinSetTextFn = void(__thiscall*)(void*, const void*);
using WinSetVisibleFn = void(__thiscall*)(void*, bool);
using WinIsVisibleFn = bool(__thiscall*)(const void*, bool);
using WinIsHitFn = bool(__thiscall*)(const void*, const CeguiVector2&);
using WinSetAlphaFn = void(__thiscall*)(void*, float);
using WinSetAlwaysOnTopFn = void(__thiscall*)(void*, bool);
using WinSetClippedFn = void(__thiscall*)(void*, bool);
using WinGetWindowPosFn = const CeguiUVector2*(__thiscall*)(void*);
using WinSetWindowPosFn = void(__thiscall*)(void*, const CeguiUVector2&);
using WinSetWindowSizeFn = void(__thiscall*)(void*, const CeguiUVector2&);
using WinSetPosAbsFn = void(__thiscall*)(void*, int, const CeguiVector2&);
using WinSetWidthAbsFn = void(__thiscall*)(void*, int, float);
using StaticImgSetImagePtrFn = void(__thiscall*)(void*, const void*);
using StaticImgSetImagePairFn = void(__thiscall*)(void*, const void*, const void*);
using StrCtorFn = void(__thiscall*)(void*, const char*);
using StrCtorUtf8Fn = void(__thiscall*)(void*, const unsigned char*);
using StrDtorFn = void(__thiscall*)(void*);

struct CeguiApi {
    bool ready = false;
    bool init_logged = false;
    WmGetSingletonPtrFn wm_get_ptr = nullptr;
    WmIsWindowPresentFn wm_is_present = nullptr;
    WmGetWindowFn wm_get_window = nullptr;
    WmCreateWindowFn wm_create_window = nullptr;
    McGetSingletonPtrFn mc_get_ptr = nullptr;
    McGetPositionFn mc_get_pos = nullptr;
    WinAddChildFn win_add_child = nullptr;
    WinSetPropertyFn win_set_property = nullptr;
    WinSetTextFn win_set_text = nullptr;
    WinSetVisibleFn win_set_visible = nullptr;
    WinIsVisibleFn win_is_visible = nullptr;
    WinIsHitFn win_is_hit = nullptr;
    WinSetAlphaFn win_set_alpha = nullptr;
    WinSetAlwaysOnTopFn win_set_always_on_top = nullptr;
    WinSetClippedFn win_set_clipped = nullptr;
    WinGetWindowPosFn win_get_pos = nullptr;
    WinSetWindowPosFn win_set_pos = nullptr;
    WinSetWindowSizeFn win_set_size = nullptr;
    WinSetPosAbsFn win_set_pos_abs = nullptr;
    WinSetWidthAbsFn win_set_width_abs = nullptr;
    StaticImgSetImagePtrFn img_set_ptr = nullptr;
    StaticImgSetImagePairFn img_set_pair = nullptr;
    StrCtorFn str_ctor = nullptr;
    StrCtorUtf8Fn str_ctor_utf8 = nullptr;
    StrDtorFn str_dtor = nullptr;
};

CeguiApi g_cegui;

struct ScopedCeguiStr {
    OpaqueCeguiString buf;
    explicit ScopedCeguiStr(const char* s) { g_cegui.str_ctor(&buf, s ? s : ""); }
    ~ScopedCeguiStr() { g_cegui.str_dtor(&buf); }
    const void* ptr() const { return &buf; }
};

struct ScopedCeguiUtf8 {
    OpaqueCeguiString buf;
    explicit ScopedCeguiUtf8(const char* utf8) {
        g_cegui.str_ctor_utf8(&buf, reinterpret_cast<const unsigned char*>(utf8 ? utf8 : ""));
    }
    ~ScopedCeguiUtf8() { g_cegui.str_dtor(&buf); }
    const void* ptr() const { return &buf; }
};

bool InitCeguiApi() {
    if (g_cegui.ready) return true;
    HMODULE mod = GetModuleHandleA("CEGUIBase.dll");
    if (!mod) return false;

    auto resolve = [mod](const char* sym) -> FARPROC {
        return GetProcAddress(mod, sym);
    };

    g_cegui.wm_get_ptr = reinterpret_cast<WmGetSingletonPtrFn>(
        resolve("?getSingletonPtr@WindowManager@CEGUI@@SAPAV12@XZ"));
    g_cegui.wm_is_present = reinterpret_cast<WmIsWindowPresentFn>(
        resolve("?isWindowPresent@WindowManager@CEGUI@@QBE_NABVString@2@@Z"));
    g_cegui.wm_get_window = reinterpret_cast<WmGetWindowFn>(
        resolve("?getWindow@WindowManager@CEGUI@@QBEPAVWindow@2@ABVString@2@@Z"));
    g_cegui.wm_create_window = reinterpret_cast<WmCreateWindowFn>(
        resolve("?createWindow@WindowManager@CEGUI@@QAEPAVWindow@2@ABVString@2@0@Z"));
    g_cegui.mc_get_ptr = reinterpret_cast<McGetSingletonPtrFn>(
        resolve("?getSingletonPtr@MouseCursor@CEGUI@@SAPAV12@XZ"));
    g_cegui.mc_get_pos = reinterpret_cast<McGetPositionFn>(
        resolve("?getPosition@MouseCursor@CEGUI@@QBE?AVVector2@2@XZ"));
    g_cegui.win_add_child = reinterpret_cast<WinAddChildFn>(
        resolve("?addChildWindow@Window@CEGUI@@QAEXPAV12@@Z"));
    g_cegui.win_set_property = reinterpret_cast<WinSetPropertyFn>(
        resolve("?setProperty@Window@CEGUI@@QAEXABVString@2@0@Z"));
    g_cegui.win_set_text = reinterpret_cast<WinSetTextFn>(
        resolve("?setText@Window@CEGUI@@QAEXABVString@2@@Z"));
    g_cegui.win_set_visible = reinterpret_cast<WinSetVisibleFn>(
        resolve("?setVisible@Window@CEGUI@@QAEX_N@Z"));
    g_cegui.win_is_visible = reinterpret_cast<WinIsVisibleFn>(
        resolve("?isVisible@Window@CEGUI@@QBE_N_N@Z"));
    g_cegui.win_is_hit = reinterpret_cast<WinIsHitFn>(
        resolve("?isHit@Window@CEGUI@@UBE_NABVVector2@2@@Z"));
    g_cegui.win_set_alpha = reinterpret_cast<WinSetAlphaFn>(
        resolve("?setAlpha@Window@CEGUI@@QAEXM@Z"));
    g_cegui.win_set_always_on_top = reinterpret_cast<WinSetAlwaysOnTopFn>(
        resolve("?setAlwaysOnTop@Window@CEGUI@@QAEX_N@Z"));
    g_cegui.win_set_clipped = reinterpret_cast<WinSetClippedFn>(
        resolve("?setClippedByParent@Window@CEGUI@@QAEX_N@Z"));
    g_cegui.win_get_pos = reinterpret_cast<WinGetWindowPosFn>(
        resolve("?getWindowPosition@Window@CEGUI@@QBEABVUVector2@2@XZ"));
    g_cegui.win_set_pos = reinterpret_cast<WinSetWindowPosFn>(
        resolve("?setWindowPosition@Window@CEGUI@@QAEXABVUVector2@2@@Z"));
    g_cegui.win_set_size = reinterpret_cast<WinSetWindowSizeFn>(
        resolve("?setWindowSize@Window@CEGUI@@QAEXABVUVector2@2@@Z"));
    g_cegui.win_set_pos_abs = reinterpret_cast<WinSetPosAbsFn>(
        resolve("?setPosition@Window@CEGUI@@QAEXW4MetricsMode@2@ABVVector2@2@@Z"));
    g_cegui.win_set_width_abs = reinterpret_cast<WinSetWidthAbsFn>(
        resolve("?setWidth@Window@CEGUI@@QAEXW4MetricsMode@2@M@Z"));
    g_cegui.img_set_ptr = reinterpret_cast<StaticImgSetImagePtrFn>(
        resolve("?setImage@StaticImage@CEGUI@@QAEXPBVImage@2@@Z"));
    g_cegui.img_set_pair = reinterpret_cast<StaticImgSetImagePairFn>(
        resolve("?setImage@StaticImage@CEGUI@@QAEXABVString@2@0@Z"));
    g_cegui.str_ctor = reinterpret_cast<StrCtorFn>(
        resolve("??0String@CEGUI@@QAE@PBD@Z"));
    g_cegui.str_ctor_utf8 = reinterpret_cast<StrCtorUtf8Fn>(
        resolve("??0String@CEGUI@@QAE@PBE@Z"));
    g_cegui.str_dtor = reinterpret_cast<StrDtorFn>(
        resolve("??1String@CEGUI@@QAE@XZ"));

    g_cegui.ready = g_cegui.wm_get_ptr && g_cegui.wm_is_present && g_cegui.wm_get_window &&
                    g_cegui.wm_create_window && g_cegui.mc_get_ptr && g_cegui.mc_get_pos &&
                    g_cegui.win_add_child && g_cegui.win_set_property && g_cegui.win_set_text &&
                    g_cegui.win_set_visible && g_cegui.win_is_visible && g_cegui.win_is_hit &&
                    g_cegui.win_set_alpha && g_cegui.win_set_always_on_top &&
                    g_cegui.win_set_clipped && g_cegui.win_get_pos && g_cegui.win_set_pos &&
                    g_cegui.win_set_size && g_cegui.win_set_pos_abs && g_cegui.win_set_width_abs &&
                    g_cegui.img_set_ptr && g_cegui.img_set_pair && g_cegui.str_ctor &&
                    g_cegui.str_ctor_utf8 && g_cegui.str_dtor;
    if (!g_cegui.init_logged) {
        g_cegui.init_logged = true;
        LogMsg(0, "CEGUIBase.dll API init: %s (base=%p)", g_cegui.ready ? "OK" : "FAILED", mod);
    }
    return g_cegui.ready;
}

void* GetWindowIfPresent(void* wm, const char* name) {
    ScopedCeguiStr s(name);
    if (!g_cegui.wm_is_present(wm, s.ptr())) return nullptr;
    return g_cegui.wm_get_window(wm, s.ptr());
}

void SetProp(void* win, const char* key, const char* val) {
    if (!win) return;
    ScopedCeguiStr k(key);
    ScopedCeguiStr v(val);
    g_cegui.win_set_property(win, k.ptr(), v.ptr());
}

void SetRect(void* win, float x, float y, float w, float h) {
    if (!win) return;
    CeguiUVector2 pos = {{0.0f, x}, {0.0f, y}};
    CeguiUVector2 sz = {{0.0f, w}, {0.0f, h}};
    g_cegui.win_set_pos(win, pos);
    g_cegui.win_set_size(win, sz);
}

void* CreateChild(void* wm, void* parent, const char* type, const char* name,
                  float x, float y, float w, float h) {
    void* existing = GetWindowIfPresent(wm, name);
    if (existing) return existing;
    ScopedCeguiStr t(type);
    ScopedCeguiStr n(name);
    void* win = g_cegui.wm_create_window(wm, t.ptr(), n.ptr());
    if (!win) return nullptr;
    g_cegui.win_add_child(parent, win);
    SetRect(win, x, y, w, h);
    SetProp(win, "UnifiedMaxSize", "{{1.000000,0.000000},{1.000000,0.000000}}");
    return win;
}

int ParseBoolValue(const char* val) {
    if (!val) return -1;
    if (strstr(val, "true") != nullptr || strcmp(val, "1") == 0) return 1;
    if (strstr(val, "false") != nullptr || strcmp(val, "0") == 0) return 0;
    return -1;
}

void InitIniPath() {
    if (g_ini_path[0]) return;
    GetModuleFileNameA(nullptr, g_ini_path, MAX_PATH);
    char* slash = strrchr(g_ini_path, '\\');
    if (slash) {
        lstrcpyA(slash + 1, "pal4_party.ini");
    } else {
        lstrcpyA(g_ini_path, "pal4_party.ini");
    }
}

void SavePartyConfig() {
    InitIniPath();
    WritePrivateProfileStringA("Party", "PartySize", g_party_4_desired ? "4" : "3", g_ini_path);
}

void ShowNativeHint(const char* gbk_text) {
    if (!g_addr.fn_get_frame_mgr || !g_addr.fn_get_hint_wnd || !g_addr.fn_show_hint) return;
    using GetFrameMgrFn = void*(__cdecl*)();
    using GetHintWndFn = void*(__thiscall*)(void*);
    using ShowHintFn = void(__thiscall*)(void*, const char*, const float*, float, int, int);

    void* mgr = reinterpret_cast<GetFrameMgrFn>(g_addr.fn_get_frame_mgr)();
    if (!mgr) return;
    void* hint = reinterpret_cast<GetHintWndFn>(g_addr.fn_get_hint_wnd)(mgr);
    if (!hint) return;
    float pos[2] = {0.5f, 0.2f};
    reinterpret_cast<ShowHintFn>(g_addr.fn_show_hint)(hint, gbk_text, pos, 2.0f, 0, 0);
}

void GbkToUtf8Buf(const char* gbk, char* out_utf8, int out_size) {
    if (!gbk || !out_utf8 || out_size <= 0) return;
    out_utf8[0] = '\0';
    wchar_t wbuf[128];
    int wn = MultiByteToWideChar(936, 0, gbk, -1, wbuf, 128);
    if (wn > 0) {
        WideCharToMultiByte(CP_UTF8, 0, wbuf, wn, out_utf8, out_size, nullptr, nullptr);
    }
}

bool PatchByte(uintptr_t addr, BYTE value) {
    if (!addr) return false;
    DWORD old_prot = 0;
    auto* p = reinterpret_cast<BYTE*>(addr);
    if (VirtualProtect(p, 1, PAGE_EXECUTE_READWRITE, &old_prot)) {
        *p = value;
        VirtualProtect(p, 1, old_prot, &old_prot);
        FlushInstructionCache(GetCurrentProcess(), p, 1);
        return true;
    }
    return false;
}

void ApplyPartyModePatches(bool enable4) {
    BYTE cap = enable4 ? 4 : 3;
    bool ok1 = PatchByte(g_addr.patch_on_player_added_1, cap);
    bool ok2 = PatchByte(g_addr.patch_on_player_added_2, cap);
    bool ok3 = PatchByte(g_addr.patch_atb_slot, cap);
    bool ok4 = PatchByte(g_addr.patch_autosub_slot, cap);
    g_party_4_applied = enable4;
    LogMsg(0, "ApplyPartyModePatches(%s): slot1=%d slot2=%d atb=%d autosub=%d",
           enable4 ? "4-party" : "3-party", ok1, ok2, ok3, ok4);
}

extern "C" const Vec3* __fastcall ResolvePlayerFormationPos(int slot) {
    if (g_party_4_applied) {
        if (slot >= 0 && slot < 4) return &kFourPartyPos[slot];
        return reinterpret_cast<const Vec3*>(g_addr.data_default_vec3);
    }
    if (slot >= 0 && slot < 3 && g_addr.data_formation_3p) {
        return reinterpret_cast<const Vec3*>(g_addr.data_formation_3p) + slot;
    }
    return reinterpret_cast<const Vec3*>(g_addr.data_default_vec3);
}

__declspec(naked) void FormationPosHook() {
    __asm {
        mov eax, [ecx]
        call dword ptr [eax + 0x14]
        mov ecx, eax
        jmp ResolvePlayerFormationPos
    }
}

XInputGetStateFn g_xinput_get_state = nullptr;
bool g_xinput_resolved = false;

void ResolveXInputOnce() {
    if (g_xinput_resolved) return;
    g_xinput_resolved = true;
    const char* dlls[] = {"xinput1_4.dll", "xinput9_1_0.dll", "xinput1_3.dll"};
    HMODULE mod = nullptr;
    for (const char* name : dlls) {
        mod = GetModuleHandleA(name);
        if (mod) break;
    }
    if (!mod) {
        for (const char* name : dlls) {
            mod = LoadLibraryA(name);
            if (mod) break;
        }
    }
    if (mod) {
        g_xinput_get_state = reinterpret_cast<XInputGetStateFn>(
            GetProcAddress(mod, "XInputGetState"));
    }
}

bool IsGameWindowForeground() {
    HWND fg = GetForegroundWindow();
    if (!fg) return false;
    DWORD pid = 0;
    GetWindowThreadProcessId(fg, &pid);
    return pid == GetCurrentProcessId();
}

void* g_queue_btn_bg = nullptr;
void* g_queue_btn_txt = nullptr;
bool g_had_focus = false;
bool g_queue_input_active = false;
bool g_prev_f10 = false;
bool g_prev_lbtn = false;
bool g_prev_gp_y = false;

HWND FindGameMainWindow() {
    static HWND g_cached_hwnd = nullptr;
    if (g_cached_hwnd && IsWindow(g_cached_hwnd)) {
        DWORD pid = 0;
        GetWindowThreadProcessId(g_cached_hwnd, &pid);
        if (pid == GetCurrentProcessId()) return g_cached_hwnd;
    }
    struct SearchCtx { DWORD pid; HWND found; } ctx = {GetCurrentProcessId(), nullptr};
    EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
        auto* c = reinterpret_cast<SearchCtx*>(lp);
        DWORD pid = 0;
        GetWindowThreadProcessId(hwnd, &pid);
        if (pid == c->pid && IsWindowVisible(hwnd)) {
            RECT rc = {};
            if (GetClientRect(hwnd, &rc) && (rc.right - rc.left) >= 640 && (rc.bottom - rc.top) >= 480) {
                c->found = hwnd;
                return FALSE;
            }
        }
        return TRUE;
    }, reinterpret_cast<LPARAM>(&ctx));
    g_cached_hwnd = ctx.found;
    return g_cached_hwnd;
}

float GetLogicalScreenWidth() {
    // Support PAL4Plus v0.3.2 (widescreen.dll) and legacy PAL4Plus (runtime.dll)
    bool has_widescreen = (GetModuleHandleA("widescreen.dll") != nullptr) ||
                          (GetModuleHandleA("pal4mod_widescreen.dll") != nullptr) ||
                          (GetModuleHandleA("runtime.dll") != nullptr);
    if (!has_widescreen) {
        return 800.0f;
    }

    float w = 0.0f, h = 0.0f;
    HWND hwnd = FindGameMainWindow();
    if (hwnd) {
        RECT rc = {};
        if (GetClientRect(hwnd, &rc) && (rc.right - rc.left) > 0 && (rc.bottom - rc.top) > 0) {
            w = static_cast<float>(rc.right - rc.left);
            h = static_cast<float>(rc.bottom - rc.top);
        }
    }
    if ((w <= 0.0f || h <= 0.0f) && g_addr.data_cfg_screen) {
        const int* cfg = *reinterpret_cast<const int* const*>(g_addr.data_cfg_screen);
        if (cfg && cfg[0] > 0 && cfg[1] > 0) {
            w = static_cast<float>(cfg[0]);
            h = static_cast<float>(cfg[1]);
        }
    }

    float panel_w = 800.0f;
    if (w > 0.0f && h > 0.0f) {
        float sw = w / 800.0f;
        float sh = h / 600.0f;
        float us = (sw < sh) ? sw : sh;
        if (us > 0.01f) panel_w = w / us;
    }
    return panel_w;
}

void UpdateQueueBtnLabel() {
    if (!g_queue_btn_txt) return;
    char utf8[64] = {};
    GbkToUtf8Buf(g_party_4_desired ? kBtnText4Gbk : kBtnText3Gbk, utf8, sizeof(utf8));
    ScopedCeguiUtf8 s(utf8);
    g_cegui.win_set_text(g_queue_btn_txt, s.ptr());
}

void SetPartyModeDesired(bool enable4, bool show_hint_bar, const char* trigger) {
    g_party_4_desired = enable4;
    LogMsg(0, "Party mode set via %s -> desired=%s (in_combat=%d)",
           trigger, g_party_4_desired ? "4" : "3", g_in_combat_now ? 1 : 0);
    SavePartyConfig();
    UpdateQueueBtnLabel();

    if (!g_in_combat_now) {
        ApplyPartyModePatches(g_party_4_desired);
        if (show_hint_bar) ShowNativeHint(g_party_4_desired ? kHint4Gbk : kHint3Gbk);
    } else {
        if (show_hint_bar) ShowNativeHint(g_party_4_desired ? kHint4NextGbk : kHint3NextGbk);
    }
}

void UpdateQueueMenuToggle(void* wm) {
    bool fg = IsGameWindowForeground();

    DWORD now = GetTickCount();
    g_in_combat_now = (g_last_combat_tick != 0) && ((now - g_last_combat_tick) < 350);
    if (!g_in_combat_now && g_party_4_applied != g_party_4_desired) {
        ApplyPartyModePatches(g_party_4_desired);
    }

    void* role_root = GetWindowIfPresent(wm, "roleStateWindow/Root");
    void* role_p1 = GetWindowIfPresent(wm, "roleStateWindow/RolePanel1");
    void* combat_root = GetWindowIfPresent(wm, "CombatMainWindow/Root");
    bool combat_ui = combat_root && g_cegui.win_is_visible(combat_root, false);
    bool queue_visible = !g_in_combat_now && !combat_ui && role_root && role_p1 &&
                         g_cegui.win_is_visible(role_root, false) &&
                         g_cegui.win_is_visible(role_p1, false);

    bool cur_f10 = fg && ((GetAsyncKeyState(VK_F10) & 0x8000) != 0);
    bool f10_rising = g_had_focus && cur_f10 && !g_prev_f10;
    g_had_focus = fg;
    g_prev_f10 = cur_f10;
    if (f10_rising) {
        SetPartyModeDesired(!g_party_4_desired, !queue_visible, "F10");
    }

    if (!queue_visible || !fg) {
        g_queue_input_active = false;
        return;
    }

    float screen_w = GetLogicalScreenWidth();
    float btn_w = 114.0f;
    float btn_h = 28.0f;
    float btn_x = 400.0f + screen_w * 0.5f - btn_w - 6.0f;
    float btn_y = 158.0f;

    void* existing = GetWindowIfPresent(wm, "roleStateWindow/BtnPartyModeToggleBg");
    if (!existing) {
        g_queue_btn_bg = CreateChild(wm, role_root, "OiramLook/StaticImage",
                                     "roleStateWindow/BtnPartyModeToggleBg",
                                     btn_x, btn_y, btn_w, btn_h);
        if (g_queue_btn_bg) {
            g_cegui.win_set_always_on_top(g_queue_btn_bg, true);
            g_cegui.win_set_clipped(g_queue_btn_bg, false);
            SetProp(g_queue_btn_bg, "Image", "set:duihuakuang0 image:wentikuanganniu1");
            SetProp(g_queue_btn_bg, "olNormalImage", "set:duihuakuang0 image:wentikuanganniu1");

            g_queue_btn_txt = CreateChild(wm, g_queue_btn_bg, "OiramLook/StaticText",
                                          "roleStateWindow/BtnPartyModeToggleTxt",
                                          0.0f, 0.0f, btn_w, btn_h);
            if (g_queue_btn_txt) {
                g_cegui.win_set_always_on_top(g_queue_btn_txt, true);
                g_cegui.win_set_clipped(g_queue_btn_txt, false);
                SetProp(g_queue_btn_txt, "Font", "system");
                SetProp(g_queue_btn_txt, "HorzFormatting", "HorzCentred");
                SetProp(g_queue_btn_txt, "VertFormatting", "VertCentred");
                SetProp(g_queue_btn_txt, "TextColours", "tl:FF102038 tr:FF102038 bl:FF102038 br:FF102038");
                UpdateQueueBtnLabel();
            }
            LogMsg(0, "Created Queue menu party toggle button (screen_w=%.1f)", screen_w);
        }
    } else {
        g_queue_btn_bg = existing;
        g_queue_btn_txt = GetWindowIfPresent(wm, "roleStateWindow/BtnPartyModeToggleTxt");
    }

    if (!g_queue_btn_bg) {
        g_queue_input_active = false;
        return;
    }
    g_cegui.win_set_visible(g_queue_btn_bg, true);
    SetRect(g_queue_btn_bg, btn_x, btn_y, btn_w, btn_h);

    bool hovered = false;
    void* mc = g_cegui.mc_get_ptr();
    if (mc) {
        CeguiVector2 mpos = {};
        g_cegui.mc_get_pos(mc, &mpos);
        hovered = g_cegui.win_is_hit(g_queue_btn_bg, mpos) ||
                  (g_queue_btn_txt && g_cegui.win_is_hit(g_queue_btn_txt, mpos));
    }
    SetProp(g_queue_btn_bg, "Image",
            hovered ? "set:duihuakuang0 image:wentikuanganniu"
                    : "set:duihuakuang0 image:wentikuanganniu1");
    if (g_queue_btn_txt) {
        SetProp(g_queue_btn_txt, "TextColours",
                hovered ? "tl:FF281400 tr:FF281400 bl:FF281400 br:FF281400"
                        : "tl:FF102038 tr:FF102038 bl:FF102038 br:FF102038");
    }

    bool cur_lbtn = fg && ((GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0);
    bool lbtn_rising = cur_lbtn && !g_prev_lbtn;
    g_prev_lbtn = cur_lbtn;
    bool cur_gp_y = false;
    if (fg) {
        ResolveXInputOnce();
        if (g_xinput_get_state) {
            XInputState st = {};
            for (DWORD slot = 0; slot < 4; ++slot) {
                if (g_xinput_get_state(slot, &st) == 0) {
                    cur_gp_y = (st.Gamepad.wButtons & 0x8000) != 0;
                    break;
                }
            }
        }
    }
    bool gp_y_rising = cur_gp_y && !g_prev_gp_y;
    g_prev_gp_y = cur_gp_y;
    // Sample both inputs before accepting edges, including held menu-opening keys.
    bool accept_edge = g_queue_input_active;
    g_queue_input_active = true;
    if (!accept_edge || f10_rising) return;
    if (hovered && lbtn_rising) {
        SetPartyModeDesired(!g_party_4_desired, false, "QueueButtonClick");
    } else if (gp_y_rising) {
        SetPartyModeDesired(!g_party_4_desired, false, "Gamepad_Y");
    }
}

struct FourthHeroUi {
    void* frame = nullptr;
    void* kuang = nullptr;
    void* bar_hp = nullptr;
    void* bar_rage = nullptr;
    void* bar_mp = nullptr;
    void* txt_hp = nullptr;
    void* txt_rage = nullptr;
    void* txt_mp = nullptr;
    void* portrait = nullptr;
    void* name_bg = nullptr;
    void* name_img = nullptr;
    void* status_panel = nullptr;
    void* status_icons[10] = {};
    void* atb_icon = nullptr;
    int last_role_id = -1;
    bool saved_orig_x = false;
    bool moved_for_4party = false;
    CeguiUDim orig_x[3] = {};
};

FourthHeroUi g_ui4;

void EnsureFourthHeroWidgets(void* wm) {
    void* panel_role_state = GetWindowIfPresent(wm, "CombatRoleState/PanelRoleState");
    if (panel_role_state) {
        g_cegui.win_set_clipped(panel_role_state, false);
        void* existing_frame = GetWindowIfPresent(wm, "CombatRoleState/ImageFrame4");
        if (!existing_frame) {
            g_ui4 = FourthHeroUi{};
            g_ui4.frame = CreateChild(wm, panel_role_state, "OiramLook/StaticImage",
                                      "CombatRoleState/ImageFrame4", 772.0f, 0.0f, 207.0f, 142.0f);
            if (g_ui4.frame) {
                g_cegui.win_set_clipped(g_ui4.frame, false);
                SetProp(g_ui4.frame, "BackgroundColours", "tl:FFDFDFDF tr:FFDFDFDF bl:FFDFDFDF br:FFDFDFDF");

                g_ui4.kuang = CreateChild(wm, g_ui4.frame, "OiramLook/StaticImage",
                                          "CombatRoleState/zhangdoukuang4", 23.0f, 31.0f, 182.0f, 108.0f);
                if (g_ui4.kuang) {
                    g_cegui.win_set_clipped(g_ui4.kuang, false);
                    SetProp(g_ui4.kuang, "Image", "set:kuang20 image:touxiangkuang");
                    SetProp(g_ui4.kuang, "olNormalImage", "set:kuang20 image:touxiangkuang");

                    g_ui4.bar_hp = CreateChild(wm, g_ui4.kuang, "OiramLook/StaticImage",
                                               "CombatRoleState/ImageHp4", 107.0f, 15.0f, 72.0f, 4.0f);
                    SetProp(g_ui4.bar_hp, "Image", "set:gy0 image:hong");
                    SetProp(g_ui4.bar_hp, "olNormalImage", "set:gy0 image:hong");

                    g_ui4.bar_rage = CreateChild(wm, g_ui4.kuang, "OiramLook/StaticImage",
                                                 "CombatRoleState/ImageRage4", 107.0f, 38.0f, 72.0f, 4.0f);
                    SetProp(g_ui4.bar_rage, "Image", "set:gy0 image:lan");
                    SetProp(g_ui4.bar_rage, "olNormalImage", "set:gy0 image:lan");

                    g_ui4.bar_mp = CreateChild(wm, g_ui4.kuang, "OiramLook/StaticImage",
                                               "CombatRoleState/ImageMp4", 107.0f, 61.0f, 72.0f, 4.0f);
                    SetProp(g_ui4.bar_mp, "Image", "set:gy0 image:huang");
                    SetProp(g_ui4.bar_mp, "olNormalImage", "set:gy0 image:huang");
                }

                g_ui4.txt_mp = CreateChild(wm, g_ui4.frame, "OiramLook/StaticText",
                                           "CombatRoleState/StaticRoleMp4", 135.0f, 78.0f, 60.0f, 15.0f);
                g_cegui.win_set_always_on_top(g_ui4.txt_mp, true);
                SetProp(g_ui4.txt_mp, "Font", "Figures5");

                g_ui4.txt_rage = CreateChild(wm, g_ui4.frame, "OiramLook/StaticText",
                                             "CombatRoleState/StaticRoleRage4", 135.0f, 55.0f, 60.0f, 15.0f);
                g_cegui.win_set_always_on_top(g_ui4.txt_rage, true);
                SetProp(g_ui4.txt_rage, "Font", "Figures5");

                g_ui4.txt_hp = CreateChild(wm, g_ui4.frame, "OiramLook/StaticText",
                                           "CombatRoleState/StaticRoleHp4", 135.0f, 32.0f, 60.0f, 15.0f);
                g_cegui.win_set_always_on_top(g_ui4.txt_hp, true);
                SetProp(g_ui4.txt_hp, "Font", "Figures5");

                g_ui4.portrait = CreateChild(wm, g_ui4.frame, "OiramLook/StaticImage",
                                             "CombatRoleState/ImageRole4", 0.0f, 7.0f, 198.0f, 138.0f);
                if (g_ui4.portrait) {
                    g_cegui.win_set_always_on_top(g_ui4.portrait, true);
                    g_cegui.win_set_clipped(g_ui4.portrait, false);
                    SetProp(g_ui4.portrait, "HorzFormatting", "LeftAligned");

                    g_ui4.name_bg = CreateChild(wm, g_ui4.portrait, "OiramLook/StaticImage",
                                                "CombatRoleState/mingzikuang4", 3.0f, 10.0f, 21.0f, 86.0f);
                    if (g_ui4.name_bg) {
                        g_cegui.win_set_always_on_top(g_ui4.name_bg, true);
                        SetProp(g_ui4.name_bg, "Image", "set:gy0 image:mingzikuang");
                        SetProp(g_ui4.name_bg, "olNormalImage", "set:gy0 image:mingzikuang");

                        g_ui4.name_img = CreateChild(wm, g_ui4.name_bg, "OiramLook/StaticImage",
                                                     "CombatRoleState/ImgName4", 2.0f, 14.0f, 17.0f, 57.0f);
                    }

                    g_ui4.status_panel = CreateChild(wm, g_ui4.portrait, "OiramLook/StaticImage",
                                                     "CombatRoleState/StatusPanel4", 0.0f, 115.0f, 220.0f, 22.0f);
                    if (g_ui4.status_panel) {
                        g_cegui.win_set_always_on_top(g_ui4.status_panel, true);
                        g_cegui.win_set_clipped(g_ui4.status_panel, false);
                        for (int s = 0; s < 10; ++s) {
                            char sname[48];
                            wsprintfA(sname, "CombatRoleState/ImgStatus4%d", s);
                            g_ui4.status_icons[s] = CreateChild(
                                wm, g_ui4.status_panel, "OiramLook/StaticImage", sname,
                                static_cast<float>(s * 22), 0.0f, 22.0f, 22.0f);
                            if (g_ui4.status_icons[s]) {
                                g_cegui.win_set_visible(g_ui4.status_icons[s], false);
                            }
                        }
                    }
                }
                LogMsg(0, "Created 4th-hero combat HUD widgets");
            }
        } else {
            g_ui4.frame = existing_frame;
        }
    }

    void* main_root = GetWindowIfPresent(wm, "CombatMainWindow/Root");
    if (main_root) {
        void* existing_atb = GetWindowIfPresent(wm, "CombatMainWindow/StaticRole4");
        if (!existing_atb) {
            g_ui4.atb_icon = CreateChild(wm, main_root, "OiramLook/StaticImage",
                                         "CombatMainWindow/StaticRole4", 454.0f, 0.0f, 64.0f, 64.0f);
            if (g_ui4.atb_icon) {
                g_cegui.win_set_always_on_top(g_ui4.atb_icon, true);
                g_cegui.win_set_clipped(g_ui4.atb_icon, false);
            }
        } else {
            g_ui4.atb_icon = existing_atb;
        }
    }
}

void* GetAllyActorBySlot(int slot) {
    if (!g_addr.fn_get_actor_mgr || !g_addr.fn_get_by_slot) return nullptr;
    using GetActorMgrFn = void*(__cdecl*)();
    using GetBySlotFn = void*(__thiscall*)(void*, int);
    void* mgr = reinterpret_cast<GetActorMgrFn>(g_addr.fn_get_actor_mgr)();
    if (!mgr) return nullptr;
    return reinterpret_cast<GetBySlotFn>(g_addr.fn_get_by_slot)(static_cast<char*>(mgr) + 0x20, slot);
}

int GetActorCurAttr(void* actor, int attr_id) {
    using GetAttrFn = int(__thiscall*)(void*, int);
    void** vt = *reinterpret_cast<void***>(actor);
    return reinterpret_cast<GetAttrFn>(vt[0x34 / 4])(actor, attr_id);
}

int GetActorMaxAttr(void* actor, int attr_id) {
    using GetAttrFn = int(__thiscall*)(void*, int);
    void** vt = *reinterpret_cast<void***>(actor);
    return reinterpret_cast<GetAttrFn>(vt[0x30 / 4])(actor, attr_id);
}

int GetActorHpState(void* actor) {
    using GetStateFn = int(__thiscall*)(void*);
    void** vt = *reinterpret_cast<void***>(actor);
    return reinterpret_cast<GetStateFn>(vt[0xA8 / 4])(actor);
}

bool IsActorDead(void* actor) { return GetActorHpState(actor) == 3; }

float GetActorAtbProgress(void* actor) {
    return *reinterpret_cast<const float*>(static_cast<const char*>(actor) + 0x2D0);
}

int GetBuffIconId(void* buff) {
    if (!buff) return -1;
    const void* p = *reinterpret_cast<const void* const*>(buff);
    if (!p) return -1;
    return *reinterpret_cast<const int*>(static_cast<const char*>(p) + 0x40);
}

const void* GetRolePortraitImage(int role_id) {
    if (!g_addr.fn_get_role_portrait) return nullptr;
    using GetPortraitFn = const void*(__cdecl*)(int, int, int);
    return reinterpret_cast<GetPortraitFn>(g_addr.fn_get_role_portrait)(role_id, 1, 0);
}

void UpdateFourthHeroHud() {
    if (!g_logged_first_combat) {
        g_logged_first_combat = true;
        LogMsg(0, "First CombatScene::Update frame received (party_4_applied=%d)", g_party_4_applied ? 1 : 0);
    }

    g_last_combat_tick = GetTickCount();
    g_in_combat_now = true;

    if (!InitCeguiApi()) return;
    void* wm = g_cegui.wm_get_ptr();
    if (!wm) return;

    EnsureFourthHeroWidgets(wm);

    const char* frame_names[4] = {
        "CombatRoleState/ImageFrame1",
        "CombatRoleState/ImageFrame2",
        "CombatRoleState/ImageFrame3",
        "CombatRoleState/ImageFrame4",
    };

    if (!g_ui4.saved_orig_x) {
        bool all_found = true;
        for (int i = 0; i < 3; ++i) {
            void* f = GetWindowIfPresent(wm, frame_names[i]);
            if (f) {
                const CeguiUVector2* cur = g_cegui.win_get_pos(f);
                if (cur) g_ui4.orig_x[i] = cur->x;
            } else {
                all_found = false;
            }
        }
        if (all_found) g_ui4.saved_orig_x = true;
    }

    void* actor3 = GetAllyActorBySlot(3);
    if (!actor3) {
        if (g_ui4.frame) g_cegui.win_set_visible(g_ui4.frame, false);
        if (g_ui4.atb_icon) g_cegui.win_set_visible(g_ui4.atb_icon, false);
        if (g_ui4.moved_for_4party && g_ui4.saved_orig_x) {
            for (int i = 0; i < 3; ++i) {
                void* f = GetWindowIfPresent(wm, frame_names[i]);
                if (f) {
                    const CeguiUVector2* cur = g_cegui.win_get_pos(f);
                    CeguiUVector2 restored = {g_ui4.orig_x[i], cur ? cur->y : CeguiUDim{0.0f, 0.0f}};
                    g_cegui.win_set_pos(f, restored);
                }
            }
            g_ui4.moved_for_4party = false;
        }
        return;
    }

    if (!g_logged_4th_hero_active) {
        g_logged_4th_hero_active = true;
        int rid = *reinterpret_cast<const int*>(static_cast<const char*>(actor3) + 0x4A8);
        LogMsg(0, "4th hero detected in combat! actor3=%p role_id=%d", actor3, rid);
    }

    float panel_w = GetLogicalScreenWidth();
    float step = (panel_w >= 920.0f) ? 228.0f : 198.0f;
    float total_w = step * 3.0f + 207.0f;
    float start_x = (panel_w - total_w) * 0.5f;

    g_ui4.moved_for_4party = true;
    for (int i = 0; i < 4; ++i) {
        void* f = GetWindowIfPresent(wm, frame_names[i]);
        if (f) {
            g_cegui.win_set_clipped(f, false);
            const CeguiUVector2* cur = g_cegui.win_get_pos(f);
            CeguiUVector2 next = {{0.0f, start_x + step * i}, cur ? cur->y : CeguiUDim{0.0f, 0.0f}};
            g_cegui.win_set_pos(f, next);
        }
    }

    const char* sub_btns[3] = {
        "CombatRoleState/BtnSubstitution1",
        "CombatRoleState/BtnSubstitution2",
        "CombatRoleState/BtnSubstitution3",
    };
    for (int i = 0; i < 3; ++i) {
        void* sb = GetWindowIfPresent(wm, sub_btns[i]);
        if (sb) g_cegui.win_set_visible(sb, false);
    }

    int role_id = *reinterpret_cast<const int*>(static_cast<const char*>(actor3) + 0x4A8);
    bool dead = IsActorDead(actor3);

    if (g_ui4.frame) {
        g_cegui.win_set_visible(g_ui4.frame, true);

        if (role_id != g_ui4.last_role_id) {
            g_ui4.last_role_id = role_id;
            if (g_ui4.portrait) {
                const void* img = GetRolePortraitImage(role_id);
                if (img) g_cegui.img_set_ptr(g_ui4.portrait, img);
            }
            if (g_ui4.name_img) {
                const char* name_imgs[4] = {"tianhezi", "lingshazi", "menlizi", "murongzi"};
                const char* img_name = (role_id >= 0 && role_id < 4) ? name_imgs[role_id] : "menlizi";
                ScopedCeguiStr s_set("zi0");
                ScopedCeguiStr s_img(img_name);
                g_cegui.img_set_pair(g_ui4.name_img, s_set.ptr(), s_img.ptr());
            }
            if (g_ui4.atb_icon) {
                const char* atb_imgs[4] = {"101", "103", "106", "105"};
                const char* img_name = (role_id >= 0 && role_id < 4) ? atb_imgs[role_id] : "106";
                ScopedCeguiStr s_set("zhangdouxiaotouxiang0");
                ScopedCeguiStr s_img(img_name);
                g_cegui.img_set_pair(g_ui4.atb_icon, s_set.ptr(), s_img.ptr());
            }
        }

        int hp = GetActorCurAttr(actor3, 7);
        int rage = GetActorCurAttr(actor3, 8);
        int mp = GetActorCurAttr(actor3, 9);
        int max_hp = GetActorMaxAttr(actor3, 0);
        int max_mp = GetActorMaxAttr(actor3, 2);
        if (hp < 0) hp = 0;
        if (rage < 0) rage = 0;
        if (mp < 0) mp = 0;
        if (max_hp <= 0) max_hp = 1;
        if (max_mp <= 0) max_mp = 1;

        if (g_ui4.portrait) {
            g_cegui.win_set_alpha(g_ui4.portrait, 1.0f);
            if (dead || hp <= 0) {
                SetProp(g_ui4.portrait, "ImageColours", "tl:FF000000 tr:FF000000 bl:FF000000 br:FF000000");
            } else if (GetActorHpState(actor3) == 2) {
                bool phase = g_addr.data_flash_byte
                                 ? ((*reinterpret_cast<const BYTE*>(g_addr.data_flash_byte)) != 0)
                                 : ((GetTickCount() / 250) & 1);
                SetProp(g_ui4.portrait, "ImageColours",
                        phase ? "tl:FFD1CEE9 tr:FFD1CEE9 bl:FFD1CEE9 br:FFD1CEE9"
                              : "tl:FF9391CA tr:FF9391CA bl:FF9391CA br:FF9391CA");
            } else {
                SetProp(g_ui4.portrait, "ImageColours", "tl:FFFFFFFF tr:FFFFFFFF bl:FFFFFFFF br:FFFFFFFF");
            }
        }

        char numbuf[32];
        if (g_ui4.txt_hp) {
            wsprintfA(numbuf, "%d", hp);
            ScopedCeguiStr s(numbuf);
            g_cegui.win_set_text(g_ui4.txt_hp, s.ptr());
        }
        if (g_ui4.txt_rage) {
            wsprintfA(numbuf, "%d", rage);
            ScopedCeguiStr s(numbuf);
            g_cegui.win_set_text(g_ui4.txt_rage, s.ptr());
        }
        if (g_ui4.txt_mp) {
            wsprintfA(numbuf, "%d", mp);
            ScopedCeguiStr s(numbuf);
            g_cegui.win_set_text(g_ui4.txt_mp, s.ptr());
        }

        auto clamp01 = [](float v) { return v < 0.0f ? 0.0f : (v > 1.0f ? 1.0f : v); };
        if (g_ui4.bar_hp) {
            g_cegui.win_set_width_abs(g_ui4.bar_hp, 1, 72.0f * clamp01(static_cast<float>(hp) / max_hp));
        }
        if (g_ui4.bar_rage) {
            g_cegui.win_set_width_abs(g_ui4.bar_rage, 1, 72.0f * clamp01(static_cast<float>(rage) / 100.0f));
        }
        if (g_ui4.bar_mp) {
            g_cegui.win_set_width_abs(g_ui4.bar_mp, 1, 72.0f * clamp01(static_cast<float>(mp) / max_mp));
        }

        if (g_combat_role_state_wnd && g_addr.fn_buff_iter1 && g_addr.fn_buff_iter2) {
            for (int s = 0; s < 10; ++s) {
                if (g_ui4.status_icons[s]) {
                    g_cegui.win_set_visible(g_ui4.status_icons[s], false);
                    g_cegui.img_set_ptr(g_ui4.status_icons[s], nullptr);
                }
            }
            const void* const* icon_table = reinterpret_cast<const void* const*>(
                static_cast<const char*>(g_combat_role_state_wnd) + 0x120);
            int slot_out = 0;
            using GetIterFn = void(__thiscall*)(void*, void**);
            using IterIsEndFn = bool(__thiscall*)(void*);
            using IterCurFn = void*(__thiscall*)(void*);
            using IterNextFn = void(__thiscall*)(void*);
            using IterDtorFn = void(__thiscall*)(void*, int);

            const uintptr_t iter_getters[2] = {g_addr.fn_buff_iter1, g_addr.fn_buff_iter2};
            for (int pass = 0; pass < 2 && slot_out < 10; ++pass) {
                void* iter = nullptr;
                reinterpret_cast<GetIterFn>(iter_getters[pass])(actor3, &iter);
                if (!iter) continue;
                void** ivt = *reinterpret_cast<void***>(iter);
                auto is_end = reinterpret_cast<IterIsEndFn>(ivt[0x18 / 4]);
                auto get_cur = reinterpret_cast<IterCurFn>(ivt[0x0C / 4]);
                auto next_fn = reinterpret_cast<IterNextFn>(ivt[0x24 / 4]);
                auto dtor_fn = reinterpret_cast<IterDtorFn>(ivt[0]);
                while (!is_end(iter) && slot_out < 10) {
                    void* buff = get_cur(iter);
                    if (buff) {
                        int icon_id = GetBuffIconId(buff);
                        if (icon_id > 0 && icon_id < 29 && g_ui4.status_icons[slot_out]) {
                            const void* img = icon_table[icon_id];
                            if (img) {
                                g_cegui.img_set_ptr(g_ui4.status_icons[slot_out], img);
                                g_cegui.win_set_visible(g_ui4.status_icons[slot_out], true);
                                ++slot_out;
                            }
                        }
                    }
                    next_fn(iter);
                }
                dtor_fn(iter, 1);
            }
        }
    }

    if (g_ui4.atb_icon) {
        if (dead) {
            g_cegui.win_set_visible(g_ui4.atb_icon, false);
        } else {
            g_cegui.win_set_visible(g_ui4.atb_icon, true);
            float progress = GetActorAtbProgress(actor3);
            if (progress < 0.0f) progress = 0.0f;
            if (progress > 64.0f) progress = 64.0f;

            float icon_x = 454.0f + 256.0f * (progress * 0.015625f);
            float icon_y = 0.0f;
            if (g_combat_main_wnd) {
                const float* cmw = reinterpret_cast<const float*>(static_cast<const char*>(g_combat_main_wnd) + 0x2C);
                float start_x = cmw[0];
                icon_y = cmw[1];
                float end_x = cmw[2];
                icon_x = start_x + (end_x - start_x) * (progress * 0.015625f);
            }
            CeguiVector2 pos = {icon_x, icon_y};
            g_cegui.win_set_pos_abs(g_ui4.atb_icon, 1, pos);
        }
    }
}

extern "C" void __cdecl OnCombatFrameHook() {
    try {
        UpdateFourthHeroHud();
    } catch (...) {
        LogMsg(2, "EXCEPTION caught inside UpdateFourthHeroHud()");
    }
}

__declspec(naked) void CombatUpdateUiHook() {
    __asm {
        pushad
        pushfd
        call OnCombatFrameHook
        popfd
        popad
        jmp dword ptr [g_orig_combat_update]
    }
}

extern "C" void __cdecl OnRenderGuiHook() {
    if (!g_logged_first_render_gui) {
        g_logged_first_render_gui = true;
        LogMsg(0, "First CEGUI::System::renderGUI frame received");
    }
    try {
        if (InitCeguiApi()) {
            void* wm = g_cegui.wm_get_ptr();
            if (wm) UpdateQueueMenuToggle(wm);
        }
    } catch (...) {
        LogMsg(2, "EXCEPTION caught inside UpdateQueueMenuToggle()");
    }
}

__declspec(naked) void RenderGuiIatHook() {
    __asm {
        pushad
        pushfd
        call OnRenderGuiHook
        popfd
        popad
        jmp dword ptr [g_orig_render_gui]
    }
}

bool ScanAllAddresses() {
    SectionRange text = {}, rdata = {};
    if (!GetExeSection(".text", &text) || !GetExeSection(".rdata", &rdata)) {
        LogMsg(2, "ERROR: Missing .text or .rdata section");
        return false;
    }

    static const int kPatSlot6[] = {
        0xE8, -1, -1, -1, -1, 0x8B, 0xC8, 0xE8, -1, -1, -1, -1, 0x85, 0xC0, 0x75, 0x23,
        0xE8, -1, -1, -1, -1, 0x8B, 0x88, 0xFC, 0x01, 0x00, 0x00, 0x85, 0xC9, 0x74, 0x14,
        0x8B, 0x44, 0x24, 0x04, 0x50, 0xE8, -1, -1, -1, -1, 0x8B, 0xC8, 0xE8
    };
    uintptr_t fn_slot6 = FindPatternRange(text.start, text.size, kPatSlot6, sizeof(kPatSlot6) / sizeof(int));
    if (fn_slot6) {
        uintptr_t slot6_ptr = FindDwordInRange(rdata.start, rdata.size, static_cast<DWORD>(fn_slot6));
        if (slot6_ptr) g_addr.vtable_combat_update = slot6_ptr + 4;
    }

    g_addr.iat_render_gui = FindExeIatSlot("CEGUIBase.dll", "?renderGUI@System@CEGUI@@QAEXXZ");
    if (!g_addr.iat_render_gui) {
        HMODULE cegui_mod = GetModuleHandleA("CEGUIBase.dll");
        if (cegui_mod) {
            FARPROC fn_render = GetProcAddress(cegui_mod, "?renderGUI@System@CEGUI@@QAEXXZ");
            if (fn_render) {
                g_addr.iat_render_gui = FindDwordInRange(
                    rdata.start, rdata.size, reinterpret_cast<DWORD>(fn_render));
            }
        }
    }

    static const int kPatGetFrameMgr[] = {
        0x8A, 0x0D, -1, -1, -1, -1, 0xB0, 0x01, 0x84, 0xC8, 0x75, 0x2E,
        0x68, -1, -1, -1, -1, 0x68, -1, -1, -1, -1, 0x0A, 0xC8,
        0x68, 0xFF, 0x03, 0x00, 0x00, 0x68
    };
    g_addr.fn_get_frame_mgr = FindPatternRange(text.start, text.size, kPatGetFrameMgr, sizeof(kPatGetFrameMgr) / sizeof(int));

    static const int kPatGetHintWnd[] = {
        0x6A, 0xFF, 0x68, -1, -1, -1, -1, 0x64, 0xA1, 0x00, 0x00, 0x00, 0x00,
        0x50, 0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00, 0x51, 0x56, 0x8B, 0xF1,
        0x8B, 0x86, 0xC4, 0x01, 0x00, 0x00, 0x85, 0xC0, 0x75, 0x30, 0x6A, 0x48
    };
    g_addr.fn_get_hint_wnd = FindPatternRange(text.start, text.size, kPatGetHintWnd, sizeof(kPatGetHintWnd) / sizeof(int));

    static const int kPatShowHintUnique[] = {
        0x8B, 0xCE, 0xE8, -1, -1, -1, -1,
        0x8B, 0x4E, 0x24, 0xFF, 0x15, -1, -1, -1, -1,
        0xD9, 0x5C, 0x24, 0x1C,
        0x8B, 0x4E, 0x24, 0xFF, 0x15, -1, -1, -1, -1,
        0xD8, 0x0D, -1, -1, -1, -1,
        0x51, 0x8B, 0x4E, 0x24, 0xD8, 0x6C, 0x24, 0x20, 0xD9, 0x1C, 0x24, 0xFF, 0x15
    };
    uintptr_t show_hint_inner = FindPatternRange(text.start, text.size, kPatShowHintUnique, sizeof(kPatShowHintUnique) / sizeof(int));
    if (show_hint_inner >= text.start + 0x2B6) {
        uintptr_t cand = show_hint_inner - 0x2B6;
        const BYTE* p = reinterpret_cast<const BYTE*>(cand);
        if ((p[0] == 0x6A && p[1] == 0xFF) || p[0] == 0xE9) g_addr.fn_show_hint = cand;
    }

    static const int kPatOnPlayerAdded[] = {
        0x8B, 0xCB, 0x8B, 0xF8, 0xE8, -1, -1, -1, -1, 0x83, 0xFF, 0x03, 0x7D, 0x19,
        0x8B, 0x44, 0xBC, 0x0C, 0x85, 0xC0, 0x75, 0x11, 0x57, 0x8B, 0xCE, 0xE8, -1, -1, -1, -1,
        0x5F, 0x5E, 0x5B, 0x83, 0xC4, 0x18, 0xC2, 0x04, 0x00,
        0x33, 0xC0, 0x8B, 0x4C, 0x84, 0x0C, 0x85, 0xC9, 0x74, 0x0F, 0x40, 0x83, 0xF8, 0x03, 0x7C, 0xF2
    };
    uintptr_t opa = FindPatternRange(text.start, text.size, kPatOnPlayerAdded, sizeof(kPatOnPlayerAdded) / sizeof(int));
    if (opa) {
        g_addr.patch_on_player_added_1 = opa + 0x0B;
        g_addr.patch_on_player_added_2 = opa + 0x34;
    }

    static const int kPatAtbSlot[] = {
        0xFF, 0x8B, 0xCE, 0xFF, 0x50, 0x14, 0x85, 0xC0, 0x7C, 0x34,
        0x83, 0xF8, 0x03, 0x7D, 0x2F, 0x8B, 0x4C, 0x24, 0x10, 0x51, 0x8B, 0xCF, 0xE8
    };
    uintptr_t atb = FindPatternRange(text.start, text.size, kPatAtbSlot, sizeof(kPatAtbSlot) / sizeof(int));
    if (atb) g_addr.patch_atb_slot = atb + 0x0C;

    static const int kPatAutoSub[] = {
        0x84, 0xC0, 0x74, 0x0C, 0x8B, 0x16, 0x8B, 0xCE, 0xFF, 0x52, 0x14,
        0x83, 0xF8, 0x03, 0x7D, 0x1B, 0x8B, 0x4C, 0x24, 0x08, 0x8B, 0x01, 0xFF, 0x50, 0x24
    };
    uintptr_t autosub = FindPatternRange(text.start, text.size, kPatAutoSub, sizeof(kPatAutoSub) / sizeof(int));
    if (autosub) g_addr.patch_autosub_slot = autosub + 0x0D;

    static const int kPatFormationPos[] = {
        0x8B, 0x01, 0xFF, 0x50, 0x14, 0x83, 0xF8, 0x03, 0x7C, 0x06,
        0xB8, -1, -1, -1, -1, 0xC3, 0x8D, 0x0C, 0x40, 0x8D, 0x04, 0x8D, -1, -1, -1, -1, 0xC3
    };
    g_addr.fn_formation_pos = FindPatternRange(text.start, text.size, kPatFormationPos, sizeof(kPatFormationPos) / sizeof(int));
    if (g_addr.fn_formation_pos) {
        g_addr.data_default_vec3 = *reinterpret_cast<const DWORD*>(g_addr.fn_formation_pos + 11);
        g_addr.data_formation_3p = *reinterpret_cast<const DWORD*>(g_addr.fn_formation_pos + 22);
    }

    static const int kPatCombatMainWnd[] = {
        0x83, 0xEC, 0x08, 0x56, 0x8B, 0xF1, 0xE8, -1, -1, -1, -1,
        0x83, 0x78, 0x04, 0x01, 0x74, 0x3B, 0x8B, 0x44, 0x24, 0x10,
        0x83, 0xF8, 0x03, 0x7D, 0x32, 0xD9, 0x46, 0x34, 0xD8, 0x66, 0x2C
    };
    g_addr.fn_combat_main_wnd = FindPatternRange(text.start, text.size, kPatCombatMainWnd, sizeof(kPatCombatMainWnd) / sizeof(int));

    static const int kPatCombatRoleState[] = {
        0x81, 0xEC, 0x60, 0x01, 0x00, 0x00, 0x53, 0x8B, 0x1D, -1, -1, -1, -1,
        0x55, 0x56, 0x8B, 0x35, -1, -1, -1, -1, 0x57, 0x89, 0x4C, 0x24, 0x1C,
        0x8D, 0xB9, 0xB8, 0x00, 0x00, 0x00, 0x81, 0xC1, 0x94, 0x01, 0x00, 0x00
    };
    g_addr.fn_combat_role_state = FindPatternRange(text.start, text.size, kPatCombatRoleState, sizeof(kPatCombatRoleState) / sizeof(int));

    static const int kPatFlashEpilogue[] = {
        0xA0, -1, -1, -1, -1, 0x5F, 0x84, 0xC0, 0x0F, 0x94, 0xC2, 0x5E, 0x5D,
        0x88, 0x15, -1, -1, -1, -1, 0x5B, 0x81, 0xC4, 0x60, 0x01, 0x00, 0x00, 0xC3
    };
    uintptr_t flash_epi = FindPatternRange(text.start, text.size, kPatFlashEpilogue, sizeof(kPatFlashEpilogue) / sizeof(int));
    if (flash_epi) g_addr.data_flash_byte = *reinterpret_cast<const DWORD*>(flash_epi + 1);

    static const int kPatCfgScreen[] = {
        0xA1, -1, -1, -1, -1, 0x83, 0xEC, 0x3C, 0xC7, 0x00, 0x20, 0x03, 0x00, 0x00
    };
    uintptr_t cfg_ref = FindPatternRange(text.start, text.size, kPatCfgScreen, sizeof(kPatCfgScreen) / sizeof(int));
    if (cfg_ref) g_addr.data_cfg_screen = *reinterpret_cast<const DWORD*>(cfg_ref + 1);

    static const int kPatGetActorMgr[] = {
        0x8A, 0x0D, -1, -1, -1, -1, 0xB0, 0x01, 0x84, 0xC8, 0x75, 0x2E,
        0x68, -1, -1, -1, -1, 0x68, -1, -1, -1, -1, 0x0A, 0xC8,
        0x68, 0x05, 0x04, 0x00, 0x00, 0x68
    };
    g_addr.fn_get_actor_mgr = FindPatternRange(text.start, text.size, kPatGetActorMgr, sizeof(kPatGetActorMgr) / sizeof(int));

    static const int kPatGetBySlot[] = {
        0x53, 0x55, 0x8B, 0x6C, 0x24, 0x0C, 0x56, 0x57, 0x8B, 0xF9, 0x33, 0xDB,
        0x8B, 0x4F, 0x14, 0x85, 0xC9, 0x74, 0x28, 0x8B, 0x47, 0x18, 0x2B, 0xC1,
        0xC1, 0xF8, 0x02, 0x3B, 0xD8, 0x73, 0x1C, 0x8B, 0xC1, 0x8B, 0x34, 0x98,
        0x8B, 0xCE, 0x8B, 0x16, 0xFF, 0x52, 0x14, 0x3B, 0xC5, 0x74, 0x03
    };
    g_addr.fn_get_by_slot = FindPatternRange(text.start, text.size, kPatGetBySlot, sizeof(kPatGetBySlot) / sizeof(int));

    static const int kPatGetPortrait[] = {
        0x64, 0xA1, 0x00, 0x00, 0x00, 0x00, 0x6A, 0xFF, 0x68, -1, -1, -1, -1,
        0x50, 0xB8, 0x40, 0x21, 0x00, 0x00, 0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00,
        0xE8, -1, -1, -1, -1, 0x8B, 0x8C, 0x24, 0x58, 0x21, 0x00, 0x00,
        0x53, 0x33, 0xDB, 0x32, 0xC0, 0x56, 0x3B, 0xCB, 0x57, 0x75
    };
    g_addr.fn_get_role_portrait = FindPatternRange(text.start, text.size, kPatGetPortrait, sizeof(kPatGetPortrait) / sizeof(int));

    static const int kPatBuffIter1[] = {
        0x6A, 0xFF, 0x68, -1, -1, -1, -1, 0x64, 0xA1, 0x00, 0x00, 0x00, 0x00,
        0x50, 0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00, 0x83, 0xEC, 0x10,
        0x8D, 0x81, 0xB4, 0x02, 0x00, 0x00, 0x33, 0xD2, 0x89, 0x54, 0x24, 0x00,
        0x89, 0x44, 0x24, 0x0C, 0x8B, 0x48, 0x04, 0xC7, 0x44, 0x24, 0x04
    };
    g_addr.fn_buff_iter1 = FindPatternRange(text.start, text.size, kPatBuffIter1, sizeof(kPatBuffIter1) / sizeof(int));

    static const int kPatBuffIter2[] = {
        0x6A, 0xFF, 0x68, -1, -1, -1, -1, 0x64, 0xA1, 0x00, 0x00, 0x00, 0x00,
        0x50, 0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00, 0x83, 0xEC, 0x10,
        0x8D, 0x81, 0xA4, 0x02, 0x00, 0x00, 0x33, 0xD2, 0x89, 0x54, 0x24, 0x00,
        0x89, 0x44, 0x24, 0x0C, 0x8B, 0x48, 0x04, 0xC7, 0x44, 0x24, 0x04
    };
    g_addr.fn_buff_iter2 = FindPatternRange(text.start, text.size, kPatBuffIter2, sizeof(kPatBuffIter2) / sizeof(int));

    static const int kPatDlmallocAlloc[] = {
        0x2B, 0xF9, 0x8B, 0x44, 0x24, 0x10, 0x03, 0xFD, 0x89, 0x4E, 0x2C,
        0x83, 0xCF, 0x01, 0x89, 0x79, 0x04, 0x8B, 0x96, 0x68, 0x03, 0x00, 0x00
    };
    g_addr.fn_dlmalloc_sys_alloc = FindPatternRange(text.start, text.size, kPatDlmallocAlloc, sizeof(kPatDlmallocAlloc) / sizeof(int));

    static const int kPatDlmallocTrim[] = {
        0x53, 0x8B, 0x5C, 0x24, 0x0C, 0x55, 0x56, 0x8B, 0x43, 0x2C,
        0x8B, 0x8B, 0x5C, 0x03, 0x00, 0x00, 0x57, 0x8B, 0x7C, 0x24, 0x14,
        0x8B, 0x70, 0x04, 0x83, 0xE6, 0xFC
    };
    g_addr.fn_dlmalloc_systrim = FindPatternRange(text.start, text.size, kPatDlmallocTrim, sizeof(kPatDlmallocTrim) / sizeof(int));

    LogMsg(0, "Resolved Core: vtable=0x%08X iat_render_gui=0x%08X opa1=0x%08X form=0x%08X",
           static_cast<DWORD>(g_addr.vtable_combat_update),
           static_cast<DWORD>(g_addr.iat_render_gui),
           static_cast<DWORD>(g_addr.patch_on_player_added_1),
           static_cast<DWORD>(g_addr.fn_formation_pos));
    return (g_addr.vtable_combat_update != 0 && g_addr.patch_on_player_added_1 != 0);
}

bool InstallHooks() {
    ApplyPartyModePatches(g_party_4_desired);

    DWORD old_prot = 0;

    if (g_addr.fn_formation_pos) {
        auto* pos_fn = reinterpret_cast<BYTE*>(g_addr.fn_formation_pos);
        if (VirtualProtect(pos_fn, 5, PAGE_EXECUTE_READWRITE, &old_prot)) {
            pos_fn[0] = 0xE9;
            *reinterpret_cast<int32_t*>(pos_fn + 1) =
                static_cast<int32_t>(reinterpret_cast<uintptr_t>(&FormationPosHook) - (g_addr.fn_formation_pos + 5));
            VirtualProtect(pos_fn, 5, old_prot, &old_prot);
            FlushInstructionCache(GetCurrentProcess(), pos_fn, 5);
        }
    }

    if (g_addr.vtable_combat_update) {
        auto* vtable_slot = reinterpret_cast<DWORD*>(g_addr.vtable_combat_update);
        if (VirtualProtect(vtable_slot, sizeof(DWORD), PAGE_READWRITE, &old_prot)) {
            g_orig_combat_update = *vtable_slot;
            *vtable_slot = reinterpret_cast<DWORD>(&CombatUpdateUiHook);
            VirtualProtect(vtable_slot, sizeof(DWORD), old_prot, &old_prot);
        }
    }

    if (g_addr.iat_render_gui) {
        auto* render_iat = reinterpret_cast<DWORD*>(g_addr.iat_render_gui);
        if (VirtualProtect(render_iat, sizeof(DWORD), PAGE_READWRITE, &old_prot)) {
            g_orig_render_gui = *render_iat;
            *render_iat = reinterpret_cast<DWORD>(&RenderGuiIatHook);
            VirtualProtect(render_iat, sizeof(DWORD), old_prot, &old_prot);
        }
    }

    if (g_addr.fn_combat_main_wnd) {
        g_ret_combat_main_wnd = static_cast<DWORD>(g_addr.fn_combat_main_wnd + 6);
        auto* cmw_fn = reinterpret_cast<BYTE*>(g_addr.fn_combat_main_wnd);
        if (VirtualProtect(cmw_fn, 6, PAGE_EXECUTE_READWRITE, &old_prot)) {
            cmw_fn[0] = 0xE9;
            *reinterpret_cast<int32_t*>(cmw_fn + 1) =
                static_cast<int32_t>(reinterpret_cast<uintptr_t>(&CaptureCombatMainWndHook) - (g_addr.fn_combat_main_wnd + 5));
            cmw_fn[5] = 0x90;
            VirtualProtect(cmw_fn, 6, old_prot, &old_prot);
            FlushInstructionCache(GetCurrentProcess(), cmw_fn, 6);
        }
    }

    if (g_addr.fn_combat_role_state) {
        g_ret_combat_role_state = static_cast<DWORD>(g_addr.fn_combat_role_state + 6);
        auto* crsw_fn = reinterpret_cast<BYTE*>(g_addr.fn_combat_role_state);
        if (VirtualProtect(crsw_fn, 6, PAGE_EXECUTE_READWRITE, &old_prot)) {
            crsw_fn[0] = 0xE9;
            *reinterpret_cast<int32_t*>(crsw_fn + 1) =
                static_cast<int32_t>(reinterpret_cast<uintptr_t>(&CaptureCombatRoleStateWndHook) - (g_addr.fn_combat_role_state + 5));
            crsw_fn[5] = 0x90;
            VirtualProtect(crsw_fn, 6, old_prot, &old_prot);
            FlushInstructionCache(GetCurrentProcess(), crsw_fn, 6);
        }
    }

    if (g_addr.fn_dlmalloc_sys_alloc) {
        g_ret_dlmalloc_sys_alloc = static_cast<DWORD>(g_addr.fn_dlmalloc_sys_alloc + 6);
        auto* dlm_fn = reinterpret_cast<BYTE*>(g_addr.fn_dlmalloc_sys_alloc);
        if (VirtualProtect(dlm_fn, 6, PAGE_EXECUTE_READWRITE, &old_prot)) {
            dlm_fn[0] = 0xE9;
            *reinterpret_cast<int32_t*>(dlm_fn + 1) =
                static_cast<int32_t>(reinterpret_cast<uintptr_t>(&FixDlmallocSysAllocHook) - (g_addr.fn_dlmalloc_sys_alloc + 5));
            dlm_fn[5] = 0x90;
            VirtualProtect(dlm_fn, 6, old_prot, &old_prot);
            FlushInstructionCache(GetCurrentProcess(), dlm_fn, 6);
        }
    }

    if (g_addr.fn_dlmalloc_systrim) {
        auto* trim_fn = reinterpret_cast<BYTE*>(g_addr.fn_dlmalloc_systrim);
        if (VirtualProtect(trim_fn, 4, PAGE_EXECUTE_READWRITE, &old_prot)) {
            trim_fn[0] = 0x33;
            trim_fn[1] = 0xC0;
            trim_fn[2] = 0xC3;
            trim_fn[3] = 0x90;
            VirtualProtect(trim_fn, 4, old_prot, &old_prot);
            FlushInstructionCache(GetCurrentProcess(), trim_fn, 4);
        }
    }

    LogMsg(0, "All shizi.four_party hooks installed successfully.");
    return true;
}

int32_t PAL4_MOD_CALL OnSettingBefore(void*, const Pal4ModEventV1* event) {
    if (!event || event->struct_size < sizeof(Pal4ModEventV1) || !event->key) return 0;
    if (strcmp(event->key, "use_four_party") == 0) {
        return (ParseBoolValue(event->json) >= 0) ? 0 : 1;
    }
    return 0;
}

int32_t PAL4_MOD_CALL OnSettingAfter(void*, const Pal4ModEventV1* event) {
    if (!event || event->struct_size < sizeof(Pal4ModEventV1) || !event->key) return 0;
    if (strcmp(event->key, "use_four_party") == 0) {
        int b = ParseBoolValue(event->json);
        if (b >= 0) {
            SetPartyModeDesired(b != 0, false, "PAL4ModsPanel");
        }
    }
    return 0;
}

}  // namespace

extern "C" int32_t PAL4_MOD_CALL pal4_mod_register_v1(const Pal4ModHostV1* host) {
    if (!host || host->abi_version != PAL4_MOD_ABI_VERSION ||
        host->struct_size < PAL4_MOD_HOST_V1_BASE_SIZE) {
        return 0;
    }
    g_host = host;
    InitFileLogger();
    LogMsg(0, "=== shizi.four_party v2.0.2 (PAL4Plus Native MOD) ===");

    // Read initial setting from PAL4Mods panel (default: true)
    char buf[64] = {};
    if (host->get_setting(host->context, "use_four_party", buf, sizeof(buf)) > 0) {
        int b = ParseBoolValue(buf);
        if (b >= 0) g_party_4_desired = (b != 0);
    }
    LogMsg(0, "Initial use_four_party=%d", g_party_4_desired ? 1 : 0);

    if (!ScanAllAddresses()) {
        LogMsg(2, "ERROR: Critical AOB signatures not found");
        return 0;
    }

    InstallHooks();
    host->subscribe(host->context, PAL4_MOD_EVENT_SETTING, PAL4_MOD_BEFORE, OnSettingBefore, nullptr);
    host->subscribe(host->context, PAL4_MOD_EVENT_SETTING, PAL4_MOD_AFTER, OnSettingAfter, nullptr);
    return 1;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinst);
    } else if (reason == DLL_PROCESS_DETACH) {
        if (g_log_file != INVALID_HANDLE_VALUE) {
            LogMsg(0, "DLL_PROCESS_DETACH: shutting down shizi.four_party.");
            CloseHandle(g_log_file);
            g_log_file = INVALID_HANDLE_VALUE;
        }
    }
    return TRUE;
}

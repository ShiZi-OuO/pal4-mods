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
// Dual Logging (PAL4Mods host->log + pal4_speed_mod.log in game directory)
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
            lstrcpynA(slash + 1, "pal4_speed_mod.log",
                      static_cast<int>(MAX_PATH - (slash + 1 - log_path)));
        } else {
            lstrcpynA(log_path, "pal4_speed_mod.log", MAX_PATH);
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
// PE Section & AOB Scanner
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

// ============================================================================
// Speed Mod Core
// ============================================================================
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

uintptr_t g_fn_combat_update = 0;
DWORD g_ret_combat_update = 0;
uintptr_t g_fn_get_frame_mgr = 0;
uintptr_t g_fn_get_hint_wnd = 0;
uintptr_t g_fn_show_hint = 0;

volatile LONG g_speed_tier = 0;  // 0=1x, 1=1.5x, 2=2x, 3=3x
volatile LONG g_show_hint = 1;
volatile LONG g_enable_gamepad = 1;
bool g_logged_first_combat = false;

const float kSpeedMultipliers[4] = {1.0f, 1.5f, 2.0f, 3.0f};
const char* const kSpeedLabels[4] = {"1x", "1.5x", "2x", "3x"};

// GBK-encoded native hint strings: "战斗倍速：1x" / "1.5x" / "2x" / "3x"
const char kHint1x[]  = "\xd5\xbd\xb6\xb7\xb1\xb6\xcb\xd9\xa3\xba" "1x";
const char kHint15x[] = "\xd5\xbd\xb6\xb7\xb1\xb6\xcb\xd9\xa3\xba" "1.5x";
const char kHint2x[]  = "\xd5\xbd\xb6\xb7\xb1\xb6\xcb\xd9\xa3\xba" "2x";
const char kHint3x[]  = "\xd5\xbd\xb6\xb7\xb1\xb6\xcb\xd9\xa3\xba" "3x";
const char* const kSpeedHints[4] = {kHint1x, kHint15x, kHint2x, kHint3x};

XInputGetStateFn g_xinput_get_state = nullptr;
bool g_xinput_resolved = false;
DWORD g_last_combat_tick = 0;
bool g_prev_f8 = false;
WORD g_prev_gp_lr = 0;

int ParseSpeedTier(const char* val) {
    if (!val) return -1;
    // Strip optional JSON quotes
    char tmp[16] = {};
    size_t j = 0;
    for (size_t i = 0; val[i] && j < sizeof(tmp) - 1; ++i) {
        if (val[i] != '"' && val[i] != ' ' && val[i] != '\t') {
            tmp[j++] = val[i];
        }
    }
    if (strcmp(tmp, "1x") == 0) return 0;
    if (strcmp(tmp, "1.5x") == 0) return 1;
    if (strcmp(tmp, "2x") == 0) return 2;
    if (strcmp(tmp, "3x") == 0) return 3;
    return -1;
}

int ParseBoolValue(const char* val) {
    if (!val) return -1;
    if (strstr(val, "true") != nullptr || strcmp(val, "1") == 0) return 1;
    if (strstr(val, "false") != nullptr || strcmp(val, "0") == 0) return 0;
    return -1;
}

void ShowNativeHint(const char* gbk_text) {
    if (!g_show_hint) return;
    if (!g_fn_get_frame_mgr || !g_fn_get_hint_wnd || !g_fn_show_hint) return;

    using GetFrameMgrFn = void*(__cdecl*)();
    using GetHintWndFn = void*(__thiscall*)(void*);
    using ShowHintFn = void(__thiscall*)(void*, const char*, const float*, float, int, int);

    void* mgr = reinterpret_cast<GetFrameMgrFn>(g_fn_get_frame_mgr)();
    if (!mgr) return;
    void* hint = reinterpret_cast<GetHintWndFn>(g_fn_get_hint_wnd)(mgr);
    if (!hint) return;
    float pos[2] = {0.5f, 0.2f};
    reinterpret_cast<ShowHintFn>(g_fn_show_hint)(hint, gbk_text, pos, 2.0f, 0, 0);
}

void StepCombatSpeed(int delta, const char* trigger) {
    LONG old_tier = g_speed_tier;
    LONG new_tier = (old_tier + delta) & 3;
    InterlockedExchange(&g_speed_tier, new_tier);
    LogMsg(0, "Speed changed via %s: %s -> %s", trigger, kSpeedLabels[old_tier], kSpeedLabels[new_tier]);
    ShowNativeHint(kSpeedHints[new_tier]);
}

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

extern "C" void __cdecl OnCombatUpdateFrame(float* dt) {
    if (!g_logged_first_combat) {
        g_logged_first_combat = true;
        LogMsg(0, "First CombatScene::Update frame received (dt=%.4f, tier=%s)",
               dt ? *dt : -1.0f, kSpeedLabels[g_speed_tier & 3]);
    }

    DWORD now = GetTickCount();
    bool fresh_combat = (g_last_combat_tick == 0) || ((now - g_last_combat_tick) > 500);
    g_last_combat_tick = now;

    bool fg = IsGameWindowForeground();
    bool cur_f8 = fg && ((GetAsyncKeyState(VK_F8) & 0x8000) != 0);

    WORD cur_lr = 0;
    if (fg && g_enable_gamepad) {
        ResolveXInputOnce();
        if (g_xinput_get_state) {
            XInputState st = {};
            for (DWORD slot = 0; slot < 4; ++slot) {
                if (g_xinput_get_state(slot, &st) == 0) {
                    cur_lr = st.Gamepad.wButtons & 0x0300;
                    break;
                }
            }
        }
    }

    if (fresh_combat) {
        g_prev_f8 = cur_f8;
        g_prev_gp_lr = cur_lr;
    } else {
        bool f8_rising = cur_f8 && !g_prev_f8;
        WORD lr_rising = static_cast<WORD>(cur_lr & ~g_prev_gp_lr);
        g_prev_f8 = cur_f8;
        g_prev_gp_lr = cur_lr;

        if (f8_rising) {
            StepCombatSpeed(+1, "F8");
        } else if (lr_rising & 0x0200) {
            StepCombatSpeed(+1, "Gamepad_RB");
        } else if (lr_rising & 0x0100) {
            StepCombatSpeed(-1, "Gamepad_LB");
        }
    }

    LONG tier = g_speed_tier;
    if (tier > 0 && tier < 4 && dt) {
        *dt *= kSpeedMultipliers[tier];
    }
}

// Inline hook on CombatScene::Update prologue (6 bytes: 64 A1 00 00 00 00 = mov eax, fs:[0])
// Zero overlap with CombatScene::Update vtable slot (0x84948C) used by 4-party mods!
__declspec(naked) void CombatUpdatePrologueHook() {
    __asm {
        pushad
        pushfd
        lea eax, [esp + 0x28]   // pushad(0x20) + pushfd(0x04) + retaddr(0x04) -> &dt
        push eax
        call OnCombatUpdateFrame
        add esp, 4
        popfd
        popad
        mov eax, dword ptr fs:[0]
        jmp dword ptr [g_ret_combat_update]
    }
}

bool ScanAndInstallHook() {
    SectionRange text = {};
    if (!GetExeSection(".text", &text)) {
        LogMsg(2, "ERROR: Missing .text section");
        return false;
    }

    // 1. CombatScene::Update prologue (0x0058AFD0 in pal4_rw_11)
    static const int kPatCombatUpdate[] = {
        0x64, 0xA1, 0x00, 0x00, 0x00, 0x00, 0x6A, 0xFF, 0x68, -1, -1, -1, -1,
        0x50, 0x8B, 0x44, 0x24, 0x10, 0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00,
        0x81, 0xEC, 0xA0, 0x00, 0x00, 0x00, 0x56, 0x50, 0xE8, -1, -1, -1, -1,
        0x8B, 0xC8, 0xE8, -1, -1, -1, -1, 0xD9, 0x84, 0x24
    };
    g_fn_combat_update = FindPatternRange(text.start, text.size, kPatCombatUpdate, sizeof(kPatCombatUpdate) / sizeof(int));
    if (!g_fn_combat_update) {
        LogMsg(2, "ERROR: CombatScene::Update signature not found");
        return false;
    }

    // 2. Hint helpers
    static const int kPatGetFrameMgr[] = {
        0x8A, 0x0D, -1, -1, -1, -1, 0xB0, 0x01, 0x84, 0xC8, 0x75, 0x2E,
        0x68, -1, -1, -1, -1, 0x68, -1, -1, -1, -1, 0x0A, 0xC8,
        0x68, 0xFF, 0x03, 0x00, 0x00, 0x68
    };
    g_fn_get_frame_mgr = FindPatternRange(text.start, text.size, kPatGetFrameMgr, sizeof(kPatGetFrameMgr) / sizeof(int));

    static const int kPatGetHintWnd[] = {
        0x6A, 0xFF, 0x68, -1, -1, -1, -1, 0x64, 0xA1, 0x00, 0x00, 0x00, 0x00,
        0x50, 0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00, 0x51, 0x56, 0x8B, 0xF1,
        0x8B, 0x86, 0xC4, 0x01, 0x00, 0x00, 0x85, 0xC0, 0x75, 0x30, 0x6A, 0x48
    };
    g_fn_get_hint_wnd = FindPatternRange(text.start, text.size, kPatGetHintWnd, sizeof(kPatGetHintWnd) / sizeof(int));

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
        if ((p[0] == 0x6A && p[1] == 0xFF) || p[0] == 0xE9) {
            g_fn_show_hint = cand;
        }
    }

    LogMsg(0, "Resolved CombatScene::Update=0x%08X GetFrameMgr=0x%08X GetHintWnd=0x%08X ShowHint=0x%08X",
           static_cast<DWORD>(g_fn_combat_update),
           static_cast<DWORD>(g_fn_get_frame_mgr),
           static_cast<DWORD>(g_fn_get_hint_wnd),
           static_cast<DWORD>(g_fn_show_hint));

    g_ret_combat_update = static_cast<DWORD>(g_fn_combat_update + 6);
    auto* target = reinterpret_cast<BYTE*>(g_fn_combat_update);
    DWORD old_prot = 0;
    if (!VirtualProtect(target, 6, PAGE_EXECUTE_READWRITE, &old_prot)) {
        LogMsg(2, "ERROR: VirtualProtect failed on CombatScene::Update (err=%lu)", GetLastError());
        return false;
    }
    target[0] = 0xE9;
    *reinterpret_cast<int32_t*>(target + 1) =
        static_cast<int32_t>(reinterpret_cast<uintptr_t>(&CombatUpdatePrologueHook) - (g_fn_combat_update + 5));
    target[5] = 0x90;
    VirtualProtect(target, 6, old_prot, &old_prot);
    FlushInstructionCache(GetCurrentProcess(), target, 6);

    LogMsg(0, "Hooked CombatScene::Update prologue at 0x%08X -> 0x%08X",
           static_cast<DWORD>(g_fn_combat_update),
           reinterpret_cast<DWORD>(&CombatUpdatePrologueHook));
    return true;
}

void LoadInitialSettings(const Pal4ModHostV1* host) {
    char buf[64] = {};
    if (host->get_setting(host->context, "default_speed", buf, sizeof(buf)) > 0) {
        int tier = ParseSpeedTier(buf);
        if (tier >= 0) InterlockedExchange(&g_speed_tier, tier);
    }
    if (host->get_setting(host->context, "show_hint", buf, sizeof(buf)) > 0) {
        int b = ParseBoolValue(buf);
        if (b >= 0) InterlockedExchange(&g_show_hint, b);
    }
    if (host->get_setting(host->context, "enable_gamepad", buf, sizeof(buf)) > 0) {
        int b = ParseBoolValue(buf);
        if (b >= 0) InterlockedExchange(&g_enable_gamepad, b);
    }
    LogMsg(0, "Initial settings: default_speed=%s show_hint=%ld enable_gamepad=%ld",
           kSpeedLabels[g_speed_tier & 3], g_show_hint, g_enable_gamepad);
}

int32_t PAL4_MOD_CALL OnSettingBefore(void*, const Pal4ModEventV1* event) {
    if (!event || event->struct_size < sizeof(Pal4ModEventV1) || !event->key) return 0;
    if (strcmp(event->key, "default_speed") == 0) {
        return (ParseSpeedTier(event->json) >= 0) ? 0 : 1;  // reject invalid enum
    }
    if (strcmp(event->key, "show_hint") == 0 || strcmp(event->key, "enable_gamepad") == 0) {
        return (ParseBoolValue(event->json) >= 0) ? 0 : 1;
    }
    return 0;
}

int32_t PAL4_MOD_CALL OnSettingAfter(void*, const Pal4ModEventV1* event) {
    if (!event || event->struct_size < sizeof(Pal4ModEventV1) || !event->key) return 0;
    if (strcmp(event->key, "default_speed") == 0) {
        int tier = ParseSpeedTier(event->json);
        if (tier >= 0) {
            InterlockedExchange(&g_speed_tier, tier);
            LogMsg(0, "Live setting applied: default_speed=%s", kSpeedLabels[tier]);
        }
    } else if (strcmp(event->key, "show_hint") == 0) {
        int b = ParseBoolValue(event->json);
        if (b >= 0) {
            InterlockedExchange(&g_show_hint, b);
            LogMsg(0, "Live setting applied: show_hint=%d", b);
        }
    } else if (strcmp(event->key, "enable_gamepad") == 0) {
        int b = ParseBoolValue(event->json);
        if (b >= 0) {
            InterlockedExchange(&g_enable_gamepad, b);
            LogMsg(0, "Live setting applied: enable_gamepad=%d", b);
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
    LogMsg(0, "=== shizi.combat_speed v2.0.0 (PAL4Plus Native MOD) ===");

    LoadInitialSettings(host);
    if (!ScanAndInstallHook()) {
        return 0;
    }

    host->subscribe(host->context, PAL4_MOD_EVENT_SETTING, PAL4_MOD_BEFORE, OnSettingBefore, nullptr);
    host->subscribe(host->context, PAL4_MOD_EVENT_SETTING, PAL4_MOD_AFTER, OnSettingAfter, nullptr);
    return 1;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinst);
    } else if (reason == DLL_PROCESS_DETACH) {
        if (g_log_file != INVALID_HANDLE_VALUE) {
            LogMsg(0, "DLL_PROCESS_DETACH: shutting down shizi.combat_speed.");
            CloseHandle(g_log_file);
            g_log_file = INVALID_HANDLE_VALUE;
        }
    }
    return TRUE;
}

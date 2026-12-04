// language: C++17 | file: gillaMod.cpp | target: Android ARM64, Unity IL2CPP
// build: NDK r25c, arm64-v8a, android-26+
// fixes Meta Platform entitlement kick + game mods

#include <dlfcn.h>
#include <pthread.h>
#include <unistd.h>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cmath>
#include <sys/mman.h>
#include <android/log.h>

#define LOG(...)  __android_log_print(ANDROID_LOG_DEBUG, "GillaMod", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR,  "GillaMod", __VA_ARGS__)

// ═══════════════════════════════════════════════════════════════════════════
// ARM64 HOOK
// ═══════════════════════════════════════════════════════════════════════════

static bool MakeRWX(void* addr, size_t sz) {
    size_t pgsz = getpagesize();
    uintptr_t pg = (uintptr_t)addr & ~(pgsz - 1);
    return mprotect((void*)pg, sz + ((uintptr_t)addr - pg),
                    PROT_READ | PROT_WRITE | PROT_EXEC) == 0;
}

static void WriteJump(void* dst, void* target) {
    uint32_t stub[4];
    stub[0] = 0x58000051;
    stub[1] = 0xD61F0220;
    uint64_t t = (uint64_t)target;
    memcpy(&stub[2], &t, 8);
    MakeRWX(dst, 16);
    memcpy(dst, stub, 16);
    __builtin___clear_cache((char*)dst, (char*)dst + 16);
}

struct Hook {
    void*   orig       = nullptr;
    void*   trampoline = nullptr;
    uint8_t backup[16];

    Hook() { memset(backup, 0, 16); }

    bool Install(void* fn, void* hook) {
        if (!fn || !hook) return false;
        orig = fn;
        memcpy(backup, fn, 16);
        trampoline = mmap(nullptr, 32,
            PROT_READ|PROT_WRITE|PROT_EXEC,
            MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
        if (!trampoline) return false;
        memcpy(trampoline, backup, 16);
        WriteJump((uint8_t*)trampoline + 16, (uint8_t*)fn + 16);
        WriteJump(fn, hook);
        LOG("hook %p -> %p", fn, hook);
        return true;
    }

    void Remove() {
        if (!orig) return;
        MakeRWX(orig, 16);
        memcpy(orig, backup, 16);
        __builtin___clear_cache((char*)orig, (char*)orig + 16);
    }

    template<typename R, typename... A>
    R Call(A... a) { return ((R(*)(A...))trampoline)(a...); }
};

// ═══════════════════════════════════════════════════════════════════════════
// META PLATFORM BYPASS
// ═══════════════════════════════════════════════════════════════════════════

typedef uint64_t ovrRequest;
typedef void*    ovrMessageHandle;

static Hook hEntitlement;
static Hook hIsError;
static Hook hGetType;

static ovrRequest Hook_GetIsViewerEntitled() {
    LOG("entitlement intercepted - spoofing success");
    return 1337;
}
static bool Hook_IsError(ovrMessageHandle msg) {
    return false;
}
static uint32_t Hook_GetType(ovrMessageHandle msg) {
    if (!hGetType.trampoline) return 0x1000;
    return hGetType.Call<uint32_t>(msg);
}

static void* FindSym(const char* lib, const char* sym) {
    void* h = dlopen(lib, RTLD_NOW | RTLD_NOLOAD);
    if (!h) h = dlopen(lib, RTLD_NOW | RTLD_GLOBAL);
    if (!h) return nullptr;
    void* s = dlsym(h, sym);
    if (s) LOG("found %s @ %p", sym, s);
    return s;
}

static bool InstallPlatformBypass() {
    const char* libs[] = {
        "libovr_platform_loader.so",
        "libovrplatformloader.so",
        "libOVRPlatform.so",
        "liboculus.so",
        nullptr
    };
    bool ok = false;
    for (int i = 0; libs[i]; i++) {
        void* fe = FindSym(libs[i], "ovr_Entitlement_GetIsViewerEntitled");
        void* fi = FindSym(libs[i], "ovr_Message_IsError");
        void* ft = FindSym(libs[i], "ovr_Message_GetType");
        if (fe) { hEntitlement.Install(fe, (void*)Hook_GetIsViewerEntitled); ok = true; }
        if (fi) { hIsError.Install(fi,     (void*)Hook_IsError);             ok = true; }
        if (ft) { hGetType.Install(ft,     (void*)Hook_GetType); }
    }
    return ok;
}

// ═══════════════════════════════════════════════════════════════════════════
// IL2CPP
// ═══════════════════════════════════════════════════════════════════════════

struct Il2CppObject { void* klass; void* monitor; };
struct Il2CppClass;
struct Il2CppImage;
struct Il2CppAssembly;
struct Il2CppDomain;
struct Il2CppMethod;
struct Il2CppField;

static Il2CppDomain*    (*fn_domain_get)()                                             = nullptr;
static Il2CppAssembly** (*fn_domain_get_assemblies)(Il2CppDomain*, size_t*)            = nullptr;
static Il2CppImage*     (*fn_assembly_get_image)(Il2CppAssembly*)                      = nullptr;
static const char*      (*fn_image_get_name)(Il2CppImage*)                             = nullptr;
static Il2CppClass*     (*fn_class_from_name)(Il2CppImage*, const char*, const char*)  = nullptr;
static Il2CppMethod*    (*fn_class_get_method)(Il2CppClass*, const char*, int)         = nullptr;
static Il2CppField*     (*fn_class_get_field)(Il2CppClass*, const char*)               = nullptr;
static void             (*fn_field_get)(Il2CppObject*, Il2CppField*, void*)            = nullptr;
static void             (*fn_field_set)(Il2CppObject*, Il2CppField*, void*)            = nullptr;
static void             (*fn_static_get)(Il2CppField*, void*)                          = nullptr;
static void             (*fn_static_set)(Il2CppField*, void*)                          = nullptr;
static Il2CppObject*    (*fn_invoke)(Il2CppMethod*, void*, void**, Il2CppObject**)     = nullptr;

static bool IL2CPP_Init() {
    void* lib = dlopen("libil2cpp.so", RTLD_NOW | RTLD_GLOBAL);
    if (!lib) { LOGE("libil2cpp.so not found: %s", dlerror()); return false; }
#define G(v,s) v=(decltype(v))dlsym(lib,#s); if(!v) LOGE("missing "#s);
    G(fn_domain_get,            il2cpp_domain_get)
    G(fn_domain_get_assemblies, il2cpp_domain_get_assemblies)
    G(fn_assembly_get_image,    il2cpp_assembly_get_image)
    G(fn_image_get_name,        il2cpp_image_get_name)
    G(fn_class_from_name,       il2cpp_class_from_name)
    G(fn_class_get_method,      il2cpp_class_get_method_from_name)
    G(fn_class_get_field,       il2cpp_class_get_field_from_name)
    G(fn_field_get,             il2cpp_field_get_value)
    G(fn_field_set,             il2cpp_field_set_value)
    G(fn_static_get,            il2cpp_field_static_get_value)
    G(fn_static_set,            il2cpp_field_static_set_value)
    G(fn_invoke,                il2cpp_runtime_invoke)
#undef G
    return fn_domain_get && fn_class_from_name && fn_invoke;
}

static Il2CppImage* FindImage(const char* name) {
    size_t cnt = 0;
    Il2CppAssembly** asm_ = fn_domain_get_assemblies(fn_domain_get(), &cnt);
    for (size_t i = 0; i < cnt; i++) {
        Il2CppImage* img = fn_assembly_get_image(asm_[i]);
        if (img && strcmp(fn_image_get_name(img), name) == 0) return img;
    }
    return nullptr;
}

static Il2CppClass* Cls(const char* ns, const char* name) {
    Il2CppImage* img = FindImage("Assembly-CSharp.dll");
    return img ? fn_class_from_name(img, ns, name) : nullptr;
}
static Il2CppField*  Fld(Il2CppClass* c, const char* n) { return c ? fn_class_get_field(c, n) : nullptr; }
static Il2CppMethod* Mtd(Il2CppClass* c, const char* n, int a) { return c ? fn_class_get_method(c, n, a) : nullptr; }

template<typename T>
static T FGet(Il2CppObject* o, Il2CppField* f) {
    T v{}; if (o && f) fn_field_get(o, f, &v); return v;
}
template<typename T>
static void FSet(Il2CppObject* o, Il2CppField* f, T v) {
    if (o && f) fn_field_set(o, f, &v);
}
template<typename T>
static T SGet(Il2CppField* f) {
    T v{}; if (f) fn_static_get(f, &v); return v;
}
template<typename T>
static void SSet(Il2CppField* f, T v) {
    if (f) fn_static_set(f, &v);
}

static Il2CppObject* Singleton(Il2CppClass* c) {
    if (!c) return nullptr;
    const char* names[6] = {"Instance","_instance","instance","current","Current","s_instance"};
    for (int i = 0; i < 6; i++) {
        Il2CppField* f = Fld(c, names[i]);
        if (f) return SGet<Il2CppObject*>(f);
    }
    return nullptr;
}

// ═══════════════════════════════════════════════════════════════════════════
// GAME CLASSES
// ═══════════════════════════════════════════════════════════════════════════

static struct {
    Il2CppClass* PlayerHealth      = nullptr;
    Il2CppClass* GameManager       = nullptr;
    Il2CppClass* MonsterController = nullptr;
    Il2CppClass* MovementSystem    = nullptr;
    Il2CppClass* VoiceDetector     = nullptr;
    Il2CppClass* DontSplashMgr     = nullptr;

    Il2CppField* fHealth     = nullptr;
    Il2CppField* fMaxHealth  = nullptr;
    Il2CppField* fInvincible = nullptr;
    Il2CppField* fArmForce   = nullptr;
    Il2CppField* fVoiceThr   = nullptr;
    Il2CppField* fGold       = nullptr;
    Il2CppField* fSonarIntvl = nullptr;
    Il2CppField* fSinkRate   = nullptr;
    Il2CppField* fSharkSpd   = nullptr;

    Il2CppMethod* mTakeDamage = nullptr;
} G;

static Il2CppObject* s_health   = nullptr;
static Il2CppObject* s_movement = nullptr;

static void GameCtx_Init() {
    const char* ns = "";
    G.PlayerHealth      = Cls(ns, "PlayerHealth");
    G.GameManager       = Cls(ns, "GameManager");
    G.MonsterController = Cls(ns, "MonsterController");
    G.MovementSystem    = Cls(ns, "MovementSystem");
    G.VoiceDetector     = Cls(ns, "VoiceDetector");
    G.DontSplashMgr     = Cls(ns, "DontSplashManager");

    if (!G.PlayerHealth)      G.PlayerHealth      = Cls(ns, "Health");
    if (!G.GameManager)       G.GameManager       = Cls(ns, "GameController");
    if (!G.MonsterController) G.MonsterController = Cls(ns, "Monster");
    if (!G.MovementSystem)    G.MovementSystem    = Cls(ns, "ArmLocomotion");
    if (!G.VoiceDetector)     G.VoiceDetector     = Cls(ns, "MicrophoneDetector");

    G.fHealth     = Fld(G.PlayerHealth,      "currentHealth");
    G.fMaxHealth  = Fld(G.PlayerHealth,      "maxHealth");
    G.fInvincible = Fld(G.PlayerHealth,      "isInvincible");
    G.fArmForce   = Fld(G.MovementSystem,    "armForce");
    G.fVoiceThr   = Fld(G.VoiceDetector,     "threshold");
    G.fGold       = Fld(G.GameManager,       "collectedGold");
    G.fSonarIntvl = Fld(G.MonsterController, "sonarInterval");
    G.fSinkRate   = Fld(G.DontSplashMgr,     "platformSinkRate");
    G.fSharkSpd   = Fld(G.DontSplashMgr,     "sharkSpeed");
    G.mTakeDamage = Mtd(G.PlayerHealth,      "TakeDamage", 1);

    LOG("classes: health=%p gm=%p move=%p voice=%p",
        G.PlayerHealth, G.GameManager, G.MovementSystem, G.VoiceDetector);
}

// ═══════════════════════════════════════════════════════════════════════════
// MOD CONFIG
// ═══════════════════════════════════════════════════════════════════════════

static struct {
    bool  godMode         = false;
    bool  unlimitedGold   = false;
    bool  silentVoice     = false;
    bool  sonarSpam       = false;
    bool  freezePlatforms = false;
    bool  makoSlow        = false;
    float speedMult       = 1.0f;
} Mod;

// ═══════════════════════════════════════════════════════════════════════════
// GAME HOOKS
// ═══════════════════════════════════════════════════════════════════════════

static Hook hTakeDamage;
static Hook hHealthAwake;
static Hook hMovementAwake;
static Hook hUpdate;

static void Hook_TakeDamage(Il2CppObject* self, float amt) {
    if (Mod.godMode && self == s_health) return;
    hTakeDamage.Call<void>(self, amt);
}

static void Hook_HealthAwake(Il2CppObject* self) {
    hHealthAwake.Call<void>(self);
    s_health = self;
    LOG("PlayerHealth cached %p", self);
}

static void Hook_MovementAwake(Il2CppObject* self) {
    hMovementAwake.Call<void>(self);
    s_movement = self;
    LOG("MovementSystem cached %p", self);
}

static void Hook_Update(Il2CppObject* self) {
    hUpdate.Call<void>(self);

    if (Mod.godMode && s_health) {
        if (G.fInvincible) FSet(s_health, G.fInvincible, true);
        if (G.fHealth && G.fMaxHealth) {
            float mx = FGet<float>(s_health, G.fMaxHealth);
            if (mx > 0.f) FSet(s_health, G.fHealth, mx);
        }
    }

    if (Mod.unlimitedGold && G.GameManager && G.fGold) {
        Il2CppObject* gm = Singleton(G.GameManager);
        if (gm && FGet<int>(gm, G.fGold) < 999)
            FSet(gm, G.fGold, 999);
    }

    if (Mod.silentVoice     && G.fVoiceThr)   SSet(G.fVoiceThr,   999999.f);
    if (Mod.sonarSpam       && G.fSonarIntvl)  SSet(G.fSonarIntvl, 1.0f);
    if (Mod.freezePlatforms && G.fSinkRate)    SSet(G.fSinkRate,    0.f);
    if (Mod.makoSlow        && G.fSharkSpd)    SSet(G.fSharkSpd,    0.5f);

    if (Mod.speedMult != 1.f && s_movement && G.fArmForce)
        FSet(s_movement, G.fArmForce, 8.0f * Mod.speedMult);
}

static void InstallGameHooks() {
    if (G.mTakeDamage) {
        void* fn = *(void**)G.mTakeDamage;
        if (fn) hTakeDamage.Install(fn, (void*)Hook_TakeDamage);
    }
    if (G.PlayerHealth) {
        Il2CppMethod* m = Mtd(G.PlayerHealth, "Awake", 0);
        if (m) { void* fn = *(void**)m; if (fn) hHealthAwake.Install(fn, (void*)Hook_HealthAwake); }
    }
    if (G.MovementSystem) {
        Il2CppMethod* m = Mtd(G.MovementSystem, "Awake", 0);
        if (m) { void* fn = *(void**)m; if (fn) hMovementAwake.Install(fn, (void*)Hook_MovementAwake); }
    }
    if (G.GameManager) {
        Il2CppMethod* m = Mtd(G.GameManager, "Update", 0);
        if (!m) m = Mtd(G.GameManager, "LateUpdate", 0);
        if (m) { void* fn = *(void**)m; if (fn) hUpdate.Install(fn, (void*)Hook_Update); }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// CMD POLL
// adb shell "echo 'godmode:1' > /data/local/tmp/gillamod_cmd.txt"
// ═══════════════════════════════════════════════════════════════════════════

static void PollCmd() {
    const char* path = "/data/local/tmp/gillamod_cmd.txt";
    FILE* f = fopen(path, "r");
    if (!f) return;
    char line[64];
    memset(line, 0, 64);
    while (fgets(line, 64, f)) {
        char k[32], v[32];
        memset(k, 0, 32);
        memset(v, 0, 32);
        if (sscanf(line, "%31[^:]:%31s", k, v) != 2) continue;
        int   iv = atoi(v);
        float fv = (float)atof(v);
        if (!strcmp(k,"godmode"))     Mod.godMode         = iv;
        if (!strcmp(k,"gold"))        Mod.unlimitedGold   = iv;
        if (!strcmp(k,"silentvoice")) Mod.silentVoice     = iv;
        if (!strcmp(k,"sonarspam"))   Mod.sonarSpam       = iv;
        if (!strcmp(k,"freeze"))      Mod.freezePlatforms = iv;
        if (!strcmp(k,"makoslow"))    Mod.makoSlow        = iv;
        if (!strcmp(k,"speed"))       Mod.speedMult       = fv;
        LOG("cmd %s=%s", k, v);
    }
    fclose(f);
    remove(path);
}

// ═══════════════════════════════════════════════════════════════════════════
// MAIN THREAD
// ═══════════════════════════════════════════════════════════════════════════

static void* ModThread(void*) {
    LOG("mod thread start");

    for (int i = 0; i < 30; i++) {
        if (InstallPlatformBypass()) break;
        sleep(1);
    }

    for (int i = 0; i < 60; i++) {
        if (dlopen("libil2cpp.so", RTLD_NOW|RTLD_NOLOAD)) break;
        sleep(1);
    }
    sleep(3);

    if (!IL2CPP_Init()) { LOGE("il2cpp init failed"); return nullptr; }

    GameCtx_Init();
    InstallGameHooks();

    LOG("GillaMod ready");

    while (true) {
        PollCmd();
        usleep(300000);
    }
    return nullptr;
}

// ═══════════════════════════════════════════════════════════════════════════
// ENTRY
// ═══════════════════════════════════════════════════════════════════════════

__attribute__((constructor))
static void OnLoad() {
    LOG("GillaMod loaded");
    pthread_t t;
    pthread_create(&t, nullptr, ModThread, nullptr);
    pthread_detach(t);
}

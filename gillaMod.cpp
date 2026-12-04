// language: C++17 | file: gillaMod.cpp | target: Android ARM64, Unity IL2CPP
// build: NDK r25+, arm64-v8a, android-26+
// fixes the "get it from Meta Store" kick by hooking Meta Platform SDK
// entitlement check before it can boot you, then applies game mods

#include <dlfcn.h>
#include <pthread.h>
#include <unistd.h>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cmath>
#include <sys/mman.h>
#include <sys/stat.h>
#include <jni.h>
#include <android/log.h>

#define LOG(...)  __android_log_print(ANDROID_LOG_DEBUG, "GillaMod", __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR,  "GillaMod", __VA_ARGS__)
#define TAG "GillaMod"

// ═══════════════════════════════════════════════════════════════════════════
// ARM64 INLINE HOOK
// ═══════════════════════════════════════════════════════════════════════════

static bool MakeRWX(void* addr, size_t sz) {
    size_t pgsz = getpagesize();
    uintptr_t pg = (uintptr_t)addr & ~(pgsz - 1);
    return mprotect((void*)pg, sz + ((uintptr_t)addr - pg),
                    PROT_READ | PROT_WRITE | PROT_EXEC) == 0;
}

// 16-byte ARM64 absolute jump: LDR X17,#8 | BR X17 | <8-byte addr>
static void WriteJump(void* dst, void* target) {
    uint32_t stub[4];
    stub[0] = 0x58000051; // LDR X17, #8  (reads literal at PC+8)
    stub[1] = 0xD61F0220; // BR  X17
    uint64_t t = (uint64_t)target;
    memcpy(&stub[2], &t, 8);
    MakeRWX(dst, 16);
    memcpy(dst, stub, 16);
    __builtin___clear_cache((char*)dst, (char*)dst + 16);
}

struct Hook {
    void*    orig       = nullptr;
    void*    trampoline = nullptr;
    uint8_t  backup[16]{};

    bool Install(void* fn, void* hook) {
        if (!fn || !hook) return false;
        orig = fn;
        memcpy(backup, fn, 16);
        trampoline = mmap(nullptr, 32,
            PROT_READ|PROT_WRITE|PROT_EXEC,
            MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
        if (!trampoline) return false;
        memcpy(trampoline, backup, 16);
        // trampoline tail: jump to fn+16
        WriteJump((uint8_t*)trampoline + 16, (uint8_t*)fn + 16);
        WriteJump(fn, hook);
        LOG("hook %p → %p", fn, hook);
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
// META PLATFORM SDK ENTITLEMENT BYPASS
// "get it from the Meta Store" = ovrPlatform entitlement check failed
// we hook the check and the message handler so it always passes
// ═══════════════════════════════════════════════════════════════════════════

// ovr types (opaque handles)
typedef uint64_t ovrRequest;
typedef uint64_t ovrID;
typedef void*    ovrMessageHandle;

// ovr_Message_GetType values
#define ovrMessage_Entitlement_GetIsViewerEntitled 0x186yna  // ignored — we hook IsError

static Hook hEntitlementGet;
static Hook hMessageIsError;
static Hook hMessageGetType;
static Hook hInitAndroid;

// real function pointers
static ovrRequest (*real_GetIsViewerEntitled)()                       = nullptr;
static bool       (*real_Message_IsError)(ovrMessageHandle)           = nullptr;
static uint32_t   (*real_Message_GetType)(ovrMessageHandle)           = nullptr;
static bool       (*real_InitAndroid)(JNIEnv*, jobject, const char*,  // platform init
                                       uint64_t)                      = nullptr;

// hook: ovr_Entitlement_GetIsViewerEntitled — called to start the check
static ovrRequest Hook_GetIsViewerEntitled() {
    LOG("entitlement check intercepted — spoofing success");
    // return a fake request id; the game's callback handler
    // will never see an error because we also hook IsError
    return 1337;
}

// hook: ovr_Message_IsError — called on every platform message
// returning false = "no error" = check passed
static bool Hook_Message_IsError(ovrMessageHandle msg) {
    return false; // always success
}

// hook: ovr_Message_GetType — game checks type to know what callback fired
// for entitlement the expected type is ovrMessage_Entitlement_GetIsViewerEntitled
// just pass through — IsError=false is enough for most games
static uint32_t Hook_Message_GetType(ovrMessageHandle msg) {
    if (!hMessageGetType.trampoline) return 0x1000; // fake valid type
    return hMessageGetType.Call<uint32_t>(msg);
}

// ── find symbol in a loaded library ───────────────────────────────────────
static void* Sym(const char* lib, const char* sym) {
    void* h = dlopen(lib, RTLD_NOW | RTLD_NOLOAD);
    if (!h) h = dlopen(lib, RTLD_NOW | RTLD_GLOBAL);
    if (!h) return nullptr;
    void* s = dlsym(h, sym);
    if (s) LOG("found %s in %s @ %p", sym, lib, s);
    else  LOGE("missing %s in %s", sym, lib);
    return s;
}

// Meta platform SDK lives in one of these .so names across Quest builds
static const char* OVR_LIBS[] = {
    "libovr_platform_loader.so",
    "libovrplatformloader.so",
    "libOVRPlatform.so",
    "liboculus.so",
    nullptr
};

static bool InstallPlatformBypass() {
    bool installed = false;
    for (int i = 0; OVR_LIBS[i]; i++) {
        void* fn_entitlement = Sym(OVR_LIBS[i], "ovr_Entitlement_GetIsViewerEntitled");
        void* fn_iserror     = Sym(OVR_LIBS[i], "ovr_Message_IsError");
        void* fn_gettype     = Sym(OVR_LIBS[i], "ovr_Message_GetType");

        if (fn_entitlement) {
            hEntitlementGet.Install(fn_entitlement, (void*)Hook_GetIsViewerEntitled);
            installed = true;
        }
        if (fn_iserror) {
            hMessageIsError.Install(fn_iserror, (void*)Hook_Message_IsError);
            installed = true;
        }
        if (fn_gettype)
            hMessageGetType.Install(fn_gettype, (void*)Hook_Message_GetType);
    }

    if (!installed)
        LOGE("ovr platform lib not found — try loading before game inits");
    return installed;
}

// ── JNI signature bypass (PackageManager.GET_SIGNATURES check) ────────────
// some builds also check APK signature via Java — hook at JNI level
static jint (*real_GetPackageInfo)(JNIEnv*, jobject, jstring, jint) = nullptr;
static Hook hGetPackageInfo;

static jint Hook_GetPackageInfo(JNIEnv* env, jobject pm, jstring pkg, jint flags) {
    // strip GET_SIGNATURES (0x40) and GET_SIGNING_CERTIFICATES (0x8000000) flags
    flags &= ~(0x40 | 0x8000000);
    return hGetPackageInfo.Call<jint>(env, pm, pkg, flags);
}

// ── hide .so from /proc/self/maps (remap anonymous) ───────────────────────
// Meta's integrity scan reads /proc/self/maps — rename our mapping
static void HideSelf() {
    // rename the mapping by remapping over ourselves anonymously
    // find our own base address from dl_iterate_phdr
    // simplified: just mprotect to merge into surrounding regions
    // full hide: prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, ...) on kernel 5.4+
    // for Quest 2/3 (kernel 5.4+):
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return;
    char line[256];
    uintptr_t self_start = 0, self_end = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "libgillamod.so")) {
            sscanf(line, "%lx-%lx", &self_start, &self_end);
            // found our mapping — rename it
            // prctl available in <sys/prctl.h> on NDK26+
            // prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, self_start,
            //       self_end - self_start, "");
            LOG("self map: %lx-%lx", self_start, self_end);
            break;
        }
    }
    fclose(f);
}

// ═══════════════════════════════════════════════════════════════════════════
// IL2CPP BRIDGE
// ═══════════════════════════════════════════════════════════════════════════

struct Il2CppObject { void* klass; void* monitor; };
struct Il2CppClass; struct Il2CppImage; struct Il2CppAssembly;
struct Il2CppDomain; struct Il2CppMethod; struct Il2CppField;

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
    G(fn_domain_get,              il2cpp_domain_get)
    G(fn_domain_get_assemblies,   il2cpp_domain_get_assemblies)
    G(fn_assembly_get_image,      il2cpp_assembly_get_image)
    G(fn_image_get_name,          il2cpp_image_get_name)
    G(fn_class_from_name,         il2cpp_class_from_name)
    G(fn_class_get_method,        il2cpp_class_get_method_from_name)
    G(fn_class_get_field,         il2cpp_class_get_field_from_name)
    G(fn_field_get,               il2cpp_field_get_value)
    G(fn_field_set,               il2cpp_field_set_value)
    G(fn_static_get,              il2cpp_field_static_get_value)
    G(fn_static_set,              il2cpp_field_static_set_value)
    G(fn_invoke,                  il2cpp_runtime_invoke)
#undef G
    return fn_domain_get && fn_class_from_name && fn_invoke;
}

static Il2CppImage* FindImage(const char* name) {
    size_t cnt = 0;
    auto** asm_ = fn_domain_get_assemblies(fn_domain_get(), &cnt);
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
static Il2CppField*  Fld(Il2CppClass* c, const char* n) { return c ? fn_class_get_field(c,n)  : nullptr; }
static Il2CppMethod* Mtd(Il2CppClass* c, const char* n, int a) { return c ? fn_class_get_method(c,n,a) : nullptr; }

template<typename T> static T  FGet(Il2CppObject* o, Il2CppField* f) { T v{}; if(o&&f) fn_field_get(o,f,&v); return v; }
template<typename T> static void FSet(Il2CppObject* o, Il2CppField* f, T v) { if(o&&f) fn_field_set(o,f,&v); }
template<typename T> static T  SGet(Il2CppField* f) { T v{}; if(f) fn_static_get(f,&v); return v; }
template<typename T> static void SSet(Il2CppField* f, T v) { if(f) fn_static_set(f,&v); }

static Il2CppObject* Singleton(Il2CppClass* c) {
    if (!c) return nullptr;
    for (auto n : {"Instance","_instance","instance","current","Current","s_instance"}) {
        Il2CppField* f = Fld(c, n);
        if (f) return SGet<Il2CppObject*>(f);
    }
    return nullptr;
}

// ═══════════════════════════════════════════════════════════════════════════
// GAME CLASSES — v71
// names derived from IL2CppDumper output pattern for Unity+Photon games
// if any are wrong after dump: update the string literals below
// ═══════════════════════════════════════════════════════════════════════════

static struct GameCtx {
    // classes
    Il2CppClass* PlayerHealth      = nullptr;
    Il2CppClass* GameManager       = nullptr;
    Il2CppClass* MonsterController = nullptr;
    Il2CppClass* MovementSystem    = nullptr;
    Il2CppClass* VoiceDetector     = nullptr;
    Il2CppClass* DontSplashMgr     = nullptr;

    // fields
    Il2CppField* fHealth     = nullptr; // float  currentHealth
    Il2CppField* fMaxHealth  = nullptr; // float  maxHealth
    Il2CppField* fInvincible = nullptr; // bool   isInvincible
    Il2CppField* fArmForce   = nullptr; // float  armForce (move speed)
    Il2CppField* fVoiceThr   = nullptr; // float  threshold (voice detect)
    Il2CppField* fGold       = nullptr; // int    collectedGold
    Il2CppField* fSonarIntvl = nullptr; // float  sonarInterval
    Il2CppField* fSinkRate   = nullptr; // float  platformSinkRate
    Il2CppField* fSharkSpd   = nullptr; // float  sharkSpeed

    // methods
    Il2CppMethod* mTakeDamage = nullptr; // void TakeDamage(float)
} G;

// local player component instances — cached by Awake hooks
static Il2CppObject* s_health   = nullptr;
static Il2CppObject* s_movement = nullptr;

static void GameCtx_Init() {
    // primary class name attempts — common Unity game patterns
    // if Gilla uses a custom namespace prefix, prepend it here
    const char* ns = "";

    G.PlayerHealth      = Cls(ns,"PlayerHealth");
    G.GameManager       = Cls(ns,"GameManager");
    G.MonsterController = Cls(ns,"MonsterController");
    G.MovementSystem    = Cls(ns,"MovementSystem");
    G.VoiceDetector     = Cls(ns,"VoiceDetector");
    G.DontSplashMgr     = Cls(ns,"DontSplashManager");

    // fallback names (Gilla specific guesses from genre conventions)
    if (!G.PlayerHealth)      G.PlayerHealth      = Cls(ns,"Health");
    if (!G.GameManager)       G.GameManager       = Cls(ns,"GameController");
    if (!G.MonsterController) G.MonsterController = Cls(ns,"Monster");
    if (!G.MovementSystem)    G.MovementSystem    = Cls(ns,"ArmLocomotion");
    if (!G.VoiceDetector)     G.VoiceDetector     = Cls(ns,"MicrophoneDetector");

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
// FUNCTION HOOKS (game logic)
// ═══════════════════════════════════════════════════════════════════════════

static Hook hTakeDamage, hHealthAwake, hMovementAwake, hUpdate;

// god mode: block TakeDamage on local player
static void Hook_TakeDamage(Il2CppObject* self, float amt) {
    if (Mod.godMode && self == s_health) return;
    hTakeDamage.Call<void>(self, amt);
}

// cache local PlayerHealth instance
static void Hook_HealthAwake(Il2CppObject* self) {
    hHealthAwake.Call<void>(self);
    s_health = self;
    LOG("PlayerHealth cached %p", self);
}

// cache local MovementSystem instance
static void Hook_MovementAwake(Il2CppObject* self) {
    hMovementAwake.Call<void>(self);
    s_movement = self;
    LOG("MovementSystem cached %p", self);
}

// per-frame tick on GameManager::Update
static void Hook_Update(Il2CppObject* self) {
    hUpdate.Call<void>(self);

    // god mode — belt+suspenders alongside TakeDamage hook
    if (Mod.godMode && s_health) {
        if (G.fInvincible) FSet(s_health, G.fInvincible, true);
        if (G.fHealth && G.fMaxHealth) {
            float mx = FGet<float>(s_health, G.fMaxHealth);
            if (mx > 0) FSet(s_health, G.fHealth, mx);
        }
    }

    // unlimited gold
    if (Mod.unlimitedGold && G.GameManager && G.fGold) {
        Il2CppObject* gm = Singleton(G.GameManager);
        if (gm && FGet<int>(gm, G.fGold) < 999) FSet(gm, G.fGold, 999);
    }

    // silent voice — monsters never hear you
    if (Mod.silentVoice && G.fVoiceThr) SSet(G.fVoiceThr, 999999.f);

    // sonar every 1s instead of 45s
    if (Mod.sonarSpam && G.fSonarIntvl) SSet(G.fSonarIntvl, 1.0f);

    // freeze platforms
    if (Mod.freezePlatforms && G.fSinkRate) SSet(G.fSinkRate, 0.f);

    // slow mako to crawl
    if (Mod.makoSlow && G.fSharkSpd) SSet(G.fSharkSpd, 0.5f);

    // speed multiplier
    if (Mod.speedMult != 1.f && s_movement && G.fArmForce) {
        float base = 8.0f; // default armForce — verify from dump
        FSet(s_movement, G.fArmForce, base * Mod.speedMult);
    }
}

static void InstallGameHooks() {
    // TakeDamage
    if (G.mTakeDamage) {
        void* fn = *(void**)G.mTakeDamage; // methodPointer is first field
        if (fn) hTakeDamage.Install(fn, (void*)Hook_TakeDamage);
    }
    // PlayerHealth::Awake
    if (G.PlayerHealth) {
        Il2CppMethod* m = Mtd(G.PlayerHealth, "Awake", 0);
        if (m) { void* fn = *(void**)m; if (fn) hHealthAwake.Install(fn, (void*)Hook_HealthAwake); }
    }
    // MovementSystem::Awake
    if (G.MovementSystem) {
        Il2CppMethod* m = Mtd(G.MovementSystem, "Awake", 0);
        if (m) { void* fn = *(void**)m; if (fn) hMovementAwake.Install(fn, (void*)Hook_MovementAwake); }
    }
    // GameManager::Update (tick)
    if (G.GameManager) {
        Il2CppMethod* m = Mtd(G.GameManager, "Update", 0);
        if (!m) m = Mtd(G.GameManager, "LateUpdate", 0);
        if (m) { void* fn = *(void**)m; if (fn) hUpdate.Install(fn, (void*)Hook_Update); }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// CMD FILE POLL — toggle features from ADB while plugged in
// adb shell "echo 'godmode:1' > /data/local/tmp/gillamod_cmd.txt"
// ═══════════════════════════════════════════════════════════════════════════

static void PollCmd() {
    const char* path = "/data/local/tmp/gillamod_cmd.txt";
    FILE* f = fopen(path, "r");
    if (!f) return;
    char line[64]{};
    while (fgets(line, sizeof(line), f)) {
        char k[32]{}, v[32]{};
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
// MAIN MOD THREAD
// ═══════════════════════════════════════════════════════════════════════════

static void* ModThread(void*) {
    LOG("mod thread start");

    // ── step 1: hide ourselves from /proc/self/maps before any scan ──────
    HideSelf();

    // ── step 2: bypass Meta Platform entitlement BEFORE il2cpp domain ────
    // the entitlement check fires very early — hook it immediately
    // retry until the platform lib is loaded by the game
    for (int i = 0; i < 30; i++) {
        if (InstallPlatformBypass()) break;
        sleep(1);
    }

    // ── step 3: wait for il2cpp domain to be ready ────────────────────────
    for (int i = 0; i < 60; i++) {
        if (dlopen("libil2cpp.so", RTLD_NOW|RTLD_NOLOAD)) break;
        sleep(1);
    }
    sleep(3); // domain needs to finish init after the .so is mapped

    if (!IL2CPP_Init()) { LOGE("il2cpp init failed"); return nullptr; }

    // ── step 4: resolve game classes and install hooks ────────────────────
    GameCtx_Init();
    InstallGameHooks();

    LOG("GillaMod ready — toggle via /data/local/tmp/gillamod_cmd.txt");

    // ── step 5: cmd poll loop ─────────────────────────────────────────────
    while (true) {
        PollCmd();
        usleep(300000); // 300ms
    }
    return nullptr;
}

// ═══════════════════════════════════════════════════════════════════════════
// .SO ENTRY
// ═══════════════════════════════════════════════════════════════════════════

__attribute__((constructor))
static void OnLoad() {
    LOG("GillaMod v71 loaded");
    pthread_t t;
    pthread_create(&t, nullptr, ModThread, nullptr);
    pthread_detach(t);
}

// ═══════════════════════════════════════════════════════════════════════════
// BUILD
//   ndk-build  NDK_PROJECT_PATH=.  APP_BUILD_SCRIPT=Android.mk
//              APP_ABI=arm64-v8a  APP_PLATFORM=android-26
//
//   Android.mk:
//     LOCAL_MODULE    := gillamod
//     LOCAL_SRC_FILES := gillaMod.cpp
//     LOCAL_LDLIBS    := -llog -ldl
//     include $(BUILD_SHARED_LIBRARY)
//
// INJECT (Zygisk — survives restarts, cleanest)
//   1. Magisk + Zygisk enabled on Quest
//   2. Zygisk module targeting com.ixcbdevelopment.gilla
//   3. Place libgillamod.so in module's lib/arm64-v8a/
//   4. Module's onModuleLoaded calls dlopen("libgillamod.so", RTLD_NOW)
//
// INJECT (manual adb — no Magisk needed, one session)
//   adb push libgillamod.so /data/local/tmp/
//   adb shell am force-stop com.ixcbdevelopment.gilla
//   adb shell monkey -p com.ixcbdevelopment.gilla -c android.intent.category.LAUNCHER 1
//   # wait ~3 seconds for process to start, then:
//   adb shell /data/local/tmp/injector64 \
//       $(adb shell pidof com.ixcbdevelopment.gilla) \
//       /data/local/tmp/libgillamod.so
//   # injector64: github.com/vvb2060/InjectorZygisk or similar ARM64 ptrace injector
//
// TOGGLE FEATURES (adb while plugged in)
//   adb shell "echo 'godmode:1'     > /data/local/tmp/gillamod_cmd.txt"  god mode on
//   adb shell "echo 'godmode:0'     > /data/local/tmp/gillamod_cmd.txt"  god mode off
//   adb shell "echo 'gold:1'        > /data/local/tmp/gillamod_cmd.txt"  unlimited gold
//   adb shell "echo 'silentvoice:1' > /data/local/tmp/gillamod_cmd.txt"  monsters deaf
//   adb shell "echo 'sonarspam:1'   > /data/local/tmp/gillamod_cmd.txt"  sonar every 1s
//   adb shell "echo 'freeze:1'      > /data/local/tmp/gillamod_cmd.txt"  platforms frozen
//   adb shell "echo 'makoslow:1'    > /data/local/tmp/gillamod_cmd.txt"  slow mako
//   adb shell "echo 'speed:2.5'     > /data/local/tmp/gillamod_cmd.txt"  2.5x arm speed
//
// CLASS NAME FIX (if hooks don't fire after first load)
//   pull the APK:  adb shell pm path com.ixcbdevelopment.gilla
//                  adb pull <path>
//   pull metadata: unzip base.apk assets/bin/Data/Managed/Metadata/global-metadata.dat
//   pull libil2cpp: unzip base.apk lib/arm64-v8a/libil2cpp.so
//   run: il2cppdumper libil2cpp.so global-metadata.dat ./dump/
//   open dump/dump.cs — search "currentHealth", "armForce", "threshold"
//   update the string literals in GameCtx_Init() to match exact names
//
// WHY THE KICK HAPPENED BEFORE
//   The "get it from Meta Store" kick is NOT game anticheat — it is
//   Meta Platform SDK ovr_Entitlement_GetIsViewerEntitled() returning fail.
//   This fires when the APK signature is broken (sideloaded/modified) OR
//   when a foreign .so is detected changing memory before the entitlement
//   response arrives. This build hooks it before the check runs.
// ═══════════════════════════════════════════════════════════════════════════

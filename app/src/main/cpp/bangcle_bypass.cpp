#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <link.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
#include <sys/types.h>

#ifndef __NR_process_vm_readv
#define __NR_process_vm_readv 270
#endif

#include <android/log.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <pthread.h>
#include <string>
#include <vector>

#define LOG_TAG "youzeng-ccb"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)

namespace {

constexpr const char *kDexHelperSo = "libDexHelper.so";
constexpr const char *kMpSo = "libmp-securitycomponent.so";
constexpr const char *kIsHookedSym =
        "_ZN7android3art9ArtMethod8isHookedEP7_JNIEnvP8_jobject";
constexpr const char *kVerifyAppSym = "_Z9verifyAppP7_JNIEnvP8_jobject";
constexpr uintptr_t kIsHookedOffset = 0x32780;
constexpr uintptr_t kSuicideOffset  = 0x31c64;   // CCB DexHelper v1 (kept for CCB compatibility)
constexpr uintptr_t kVerifyAppOffset = 0x14954;

std::once_flag gInstallOnce;
std::mutex gPatchMu;
bool gPatchedIsHooked  = false;
bool gPatchedSuicide   = false;
bool gPatchedVerifyApp = false;
// 1 = 建行旧路径（只补 isHooked / 自毁入口，不拦 SIGSEGV）
// 2 = 工商等完整路径
int gBypassMode = 0;

// 进程类型快速检查（内联实现，避免前向声明问题）
static inline bool proc_is_cgb() {
    char buf[256] = {};
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    return n > 0 && std::strstr(buf, "com.cgbchina.xpt") != nullptr;
}

using AndroidDlopenExtFn = void *(*)(const char *, int, const void *);
AndroidDlopenExtFn gOrigDlopenExt = nullptr;

bool mprotect_rwx(void *addr, size_t len) {
    long page = sysconf(_SC_PAGESIZE);
    uintptr_t start = reinterpret_cast<uintptr_t>(addr) & ~(static_cast<uintptr_t>(page) - 1);
    uintptr_t end = (reinterpret_cast<uintptr_t>(addr) + len + page - 1) & ~(static_cast<uintptr_t>(page) - 1);
    return mprotect(reinterpret_cast<void *>(start), end - start, PROT_READ | PROT_WRITE | PROT_EXEC) == 0;
}

void *unwrap_b_stub(void *p) {
    for (int i = 0; i < 6 && p != nullptr; ++i) {
        uint32_t ins = 0;
        std::memcpy(&ins, p, sizeof(ins));
        if ((ins >> 26) != 0x5) {
            break;
        }
        int32_t imm26 = static_cast<int32_t>((ins & 0x03FFFFFF) << 6) >> 6;
        p = reinterpret_cast<char *>(p) + static_cast<intptr_t>(imm26) * 4;
    }
    return p;
}

bool patch_ins_ret(void *fn, uint32_t mov, const char *tag) {
    if (fn == nullptr) {
        return false;
    }
    const uint32_t stub[2] = {mov, 0xD65F03C0u};
    if (!mprotect_rwx(fn, sizeof(stub))) {
        LOGW("mprotect %s failed at %p", tag, fn);
        return false;
    }
    std::memcpy(fn, stub, sizeof(stub));
    __builtin___clear_cache(reinterpret_cast<char *>(fn),
                            reinterpret_cast<char *>(fn) + sizeof(stub));
    LOGI("patched %s at %p", tag, fn);
    return true;
}

// 直接写入（不调用 mprotect，适合 rw- 段）
// SELinux 禁止我们对 apk_data_file 做 mprotect+execmod，
// 但 rw- 段有写权限，直接 memcpy 即可写入 patch bytes。
bool patch_ins_ret_direct(void *fn, uint32_t mov, const char *tag) {
    if (fn == nullptr) {
        return false;
    }
    const uint32_t stub[2] = {mov, 0xD65F03C0u};
    std::memcpy(fn, stub, sizeof(stub));
    __builtin___clear_cache(reinterpret_cast<char *>(fn),
                            reinterpret_cast<char *>(fn) + sizeof(stub));
    LOGI("patched_direct %s at %p", tag, fn);
    return true;
}

// GOT 表项替换 stub 函数（不改指令，改函数指针）
// DexHelper 的 rw- data 段里存有自毁函数的指针（GOT 表项），
// 直接把指针改写为我们自己的无操作 stub，之后定时线程读到的就是 stub 地址。
static int __attribute__((noinline)) youzeng_suicide_bypass_stub() {
    // Replace for DexHelper's suicide function: just return 0 (= "not hooked")
    return 0;
}

// 主线程自毁且 LR/SP 无效时：不能 RET（会再撞 0x0 形成信号风暴），就地挂起保活
static uint8_t gParkStack[64 * 1024] __attribute__((aligned(16)));
static void __attribute__((noinline, noreturn)) youzeng_main_suicide_park() {
    LOGI("main suicide park: sleeping (process kept alive)");
    while (true) {
        struct timespec ts = {60, 0};
        nanosleep(&ts, nullptr);
    }
}

bool replace_got_entry(uintptr_t got_addr, const char *tag) {
    if (!got_addr) return false;
    uintptr_t stub_addr = reinterpret_cast<uintptr_t>(&youzeng_suicide_bypass_stub);
    uintptr_t *got = reinterpret_cast<uintptr_t *>(got_addr);
    uintptr_t old_val = *got;
    *got = stub_addr;
    LOGI("GOT replace %s: [%p] %p -> %p", tag,
         reinterpret_cast<void*>(got_addr),
         reinterpret_cast<void*>(old_val),
         reinterpret_cast<void*>(stub_addr));
    return true;
}

bool patch_ret0_at(void *fn, const char *tag) {
    return patch_ins_ret(fn, 0xD2800000u, tag);
}

bool patch_ret1_at(void *fn, const char *tag) {
    return patch_ins_ret(fn, 0x52800020u, tag);
}

bool patch_ret0_direct(void *fn, const char *tag) {
    return patch_ins_ret_direct(fn, 0xD2800000u, tag);
}

bool patch_ret1_direct(void *fn, const char *tag) {
    return patch_ins_ret_direct(fn, 0x52800020u, tag);
}

// ─── ELF 段信息 ───────────────────────────────────────────────────────────────

struct SoBiasQuery {
    const char *needle = nullptr;
    uintptr_t bias     = 0;
};

int phdr_cb(dl_phdr_info *info, size_t, void *data) {
    auto *q = static_cast<SoBiasQuery *>(data);
    if (info == nullptr || info->dlpi_name == nullptr || q == nullptr || q->needle == nullptr) {
        return 0;
    }
    if (std::strstr(info->dlpi_name, q->needle) == nullptr) {
        return 0;
    }
    q->bias = static_cast<uintptr_t>(info->dlpi_addr);
    return 1;
}

uintptr_t so_bias(const char *needle) {
    SoBiasQuery q{needle, 0};
    dl_iterate_phdr(phdr_cb, &q);
    return q.bias;
}

// ─── 运行时扫描自毁函数 ────────────────────────────────────────────────────────
//
// DexHelper 在磁盘上加密，内存里才是真正的 ARM64 代码。
// 自毁函数特征（AArch64）：
//   ① CLR_LR : EOR X30, X30, X30 = 0xCA1E03DE
//               ORR X30, XZR, XZR = 0xAA1F03FE
//   ② SP_ZERO: ADD SP, Xn, #0    = (ins & 0xFFFFFC1F) == 0x9100001F
//   ③ MOVZ_SMALL: MOVZ Xd, #imm, LSL 0 其中 0 < imm < 0x8000
//               = (ins & 0xFF800000) == 0xD2800000
//   ④ BR_REG : BR Xn (n ∈ [1,28]) = (ins & 0xFFFFFC1F) == 0xD61F0000
//
// 注意：DexHelper 有多个 LOAD 段，段间可能有未映射的 gap。
// 必须按每个可执行 LOAD 段单独扫描，不能跨段读内存。

static constexpr uint32_t kClrLr1   = 0xCA1E03DE; // EOR X30,X30,X30
static constexpr uint32_t kClrLr2   = 0xAA1F03FE; // MOV X30,XZR (ORR X30,XZR,XZR)

static inline bool is_sp_zero(uint32_t ins) {
    return (ins & 0xFFFFFC1Fu) == 0x9100001Fu;
}
static inline bool is_br_reg(uint32_t ins) {
    if ((ins & 0xFFFFFC1Fu) != 0xD61F0000u) return false;
    uint32_t n = (ins >> 5u) & 0x1Fu;
    return n >= 1u && n <= 28u;
}
static inline bool is_movz_small(uint32_t ins) {
    if ((ins & 0xFF800000u) != 0xD2800000u) return false;
    uint32_t imm16 = (ins >> 5u) & 0xFFFFu;
    return imm16 > 0u && imm16 < 0x8000u;
}

// 单段扫描：在 [seg_base, seg_base+seg_size) 范围内扫描自毁函数
// 两遍：先收集 CLR_LR 位置，再在 ±window 窗口内检查其余模式
static int scan_segment_for_suicide(uintptr_t seg_base, size_t seg_size, int max_patch) {
    constexpr size_t kWindow = 48;
    int patched = 0;

    // Pass 1: collect CLR_LR hits
    std::vector<size_t> clr_hits;
    clr_hits.reserve(256);
    for (size_t i = 0; i + 4 <= seg_size; i += 4) {
        uint32_t ins = 0;
        std::memcpy(&ins, reinterpret_cast<const void *>(seg_base + i), 4);
        if (ins == kClrLr1 || ins == kClrLr2) {
            clr_hits.push_back(i);
        }
    }
    if (clr_hits.empty()) return 0;
    LOGI("  seg=%p size=0x%zx CLR_LR hits=%zu", reinterpret_cast<void*>(seg_base), seg_size, clr_hits.size());

    // Pass 2: check window around each CLR_LR hit
    for (size_t clr_off : clr_hits) {
        size_t win_s = (clr_off >= kWindow * 4) ? clr_off - kWindow * 4 : 0;
        size_t win_e = std::min(clr_off + kWindow * 4, seg_size - 4);

        bool has_sp = false, has_br = false, has_movz = false;
        for (size_t j = win_s; j <= win_e; j += 4) {
            uint32_t ins = 0;
            std::memcpy(&ins, reinterpret_cast<const void *>(seg_base + j), 4);
            if (is_sp_zero(ins))    has_sp   = true;
            if (is_br_reg(ins))     has_br   = true;
            if (is_movz_small(ins)) has_movz = true;
        }

        if (has_sp && has_br && has_movz) {
            // 向前找函数入口（前一条 RET 之后）
            size_t fn_off = clr_off;
            size_t back_limit = (clr_off > 256) ? clr_off - 256 : 0;
            for (size_t back = clr_off; back >= 4 && back > back_limit; back -= 4) {
                uint32_t prev = 0;
                std::memcpy(&prev, reinterpret_cast<const void *>(seg_base + back - 4), 4);
                if (prev == 0xD65F03C0u) { fn_off = back; break; }
            }
            void *fn_ptr = reinterpret_cast<void *>(seg_base + fn_off);
            LOGI("  suicide @ seg+0x%zx (fn=+0x%zx)", clr_off, fn_off);
            // 先尝试 mprotect 路径（exec 段），再 fallback 到 direct write（data 段）
            if (!patch_ret0_at(fn_ptr, "suicide_memscan")) {
                patch_ret0_direct(fn_ptr, "suicide_memscan_direct");
            }
            ++patched;
            if (patched >= max_patch) break;
        }
    }
    return patched;
}

// 对所有 DexHelper 可执行 LOAD 段逐段扫描
// 收集段信息的回调
struct ExecSeg { uintptr_t start; size_t size; };
struct SegList  { const char *needle; ExecSeg segs[8]; int n; };

static int phdr_segs_cb(dl_phdr_info *info, size_t, void *data) {
    auto *q = static_cast<SegList *>(data);
    if (!info || !info->dlpi_name || !q || !q->needle) return 0;
    if (!std::strstr(info->dlpi_name, q->needle)) return 0;
    for (int i = 0; i < info->dlpi_phnum && q->n < 8; ++i) {
        const ElfW(Phdr) &ph = info->dlpi_phdr[i];
        // 扫描所有 LOAD 段（包括 RW data 段）
        // 原因：DexHelper 将自毁函数放在 ELF 的 RW data 段，
        //       在 Android/ARM64 W^X 不强制的设备上该段可被执行
        if (ph.p_type == PT_LOAD && ph.p_memsz > 0) {
            q->segs[q->n++] = {
                static_cast<uintptr_t>(info->dlpi_addr) + ph.p_vaddr,
                static_cast<size_t>(ph.p_memsz)
            };
        }
    }
    return 1;
}

static int scan_and_patch_suicide_in_memory() {
    SegList sl{"libDexHelper.so", {}, 0};
    dl_iterate_phdr(phdr_segs_cb, &sl);
    if (sl.n == 0) {
        LOGW("DexHelper not loaded yet, skip mem scan");
        return 0;
    }
    LOGI("DexHelper mem scan: %d exec segment(s)", sl.n);

    int total = 0;
    for (int i = 0; i < sl.n; ++i) {
        total += scan_segment_for_suicide(sl.segs[i].start, sl.segs[i].size, 8 - total);
        if (total >= 8) break;
    }

    if (total == 0) {
        LOGW("DexHelper mem scan: no suicide pattern found");
    } else {
        LOGI("DexHelper mem scan: patched %d suicide function(s)", total);
    }
    return total;
}

// 工商 DexHelper 把自毁直接嵌进正常指令流，特征不是清 LR 的 EOR，而是：
//   MOVZ X0, #0; MOV SP, X0; MOV X30, X0; …; BR Xn
// 跑到这里会把主线程 SP/LR 打成 0，随后跳到 0x13dc 一类小地址。
// 不能把整个函数改成 ret 0（会跳过这段正常逻辑），只把这段自毁 NOP 掉，
// 让后面的 MOVK/正常指令照常执行。
static bool is_crash_addr_mov(uint32_t ins) {
    uint32_t top = ins & 0xFF800000u;
    bool movz = (top == 0x52800000u || top == 0xD2800000u);
    uint32_t topk = ins & 0xFFE00000u;
    bool movk = (topk == 0x72800000u || topk == 0x72A00000u ||
                 topk == 0xF2800000u || topk == 0xF2A00000u);
    if (!movz && !movk) return false;
    uint32_t imm = (ins >> 5) & 0xFFFFu;
    switch (imm) {
        case 0x061c:  // 邮储 handle_exception_sig / 0x60ba8 → BR 0x61c
        case 0x10dc:
        case 0x10dd:
        case 0x11dc:
        case 0x11dd:
        case 0x12dc:  // 邮储 JNI_OnLoad 0x382b0 的 BR 目标
        case 0x12dd:
        case 0x13dc:
        case 0x13dd:
        case 0x14dc:
        case 0x14dd:
        case 0x15dc:
        case 0x15dd:
        case 0x088c:  // 广发银行 (CGB) DexHelper v2 suicide address
        case 0x088d:  // variant
        case 0xb6a2:
            return true;
        default:
            return false;
    }
}

// 固定偏移上的 isHooked 才该改成 ret 0。邮储 0x32780 解压后是
// str x23, [x19, #0x18]（高字节 0xF9），不是函数入口。
static bool looks_like_fn_prologue(uint32_t insn) {
    if (insn == 0xD503233Fu || insn == 0xD65F03C0u) return true;
    uint8_t hi = static_cast<uint8_t>(insn >> 24);
    return hi == 0xA9u || hi == 0xD1u || hi == 0xD2u;
}

#ifndef __NR_mprotect
#define __NR_mprotect 226
#endif
#ifndef __NR_process_vm_writev
#define __NR_process_vm_writev 271
#endif

// 壳用 syscall 改权限，不走被 hook 的 libc mprotect。这里同样走 syscall，
// 避免在扫描线程里再进 hooked_mprotect。
static int gPokeFailLogs = 0;

static bool poke_u32(void *addr, uint32_t value) {
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) page = 4096;
    uintptr_t start = reinterpret_cast<uintptr_t>(addr) & ~(static_cast<uintptr_t>(page) - 1);
    uintptr_t end = (reinterpret_cast<uintptr_t>(addr) + sizeof(value) + static_cast<uintptr_t>(page) - 1)
                    & ~(static_cast<uintptr_t>(page) - 1);
    if (syscall(__NR_mprotect, reinterpret_cast<void *>(start), end - start,
                PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        std::memcpy(addr, &value, sizeof(value));
        __builtin___clear_cache(reinterpret_cast<char *>(addr),
                                reinterpret_cast<char *>(addr) + sizeof(value));
        return true;
    }
    int mprotect_errno = errno;
    struct iovec local_iov { &value, sizeof(value) };
    struct iovec remote_iov { addr, sizeof(value) };
    ssize_t n = syscall(__NR_process_vm_writev, syscall(SYS_getpid),
                        &local_iov, 1, &remote_iov, 1, 0);
    if (n == static_cast<ssize_t>(sizeof(value))) {
        __builtin___clear_cache(reinterpret_cast<char *>(addr),
                                reinterpret_cast<char *>(addr) + sizeof(value));
        return true;
    }
    if (gPokeFailLogs < 4) {
        ++gPokeFailLogs;
        LOGW("poke_u32 failed addr=%p mprotect_errno=%d writev_errno=%d n=%zd",
             addr, mprotect_errno, errno, n);
    }
    return false;
}

static int nop_sp_zero_suicide_range(uintptr_t base, size_t size) {
    if (base == 0 || size < 24) return 0;
    constexpr uint32_t kNop = 0xD503201Fu;
    int patched = 0;
    for (size_t off = 0; off + 12 <= size; off += 4) {
        auto *p = reinterpret_cast<uint32_t *>(base + off);
        if (p[0] != 0xD2800000u || p[1] != 0x9100001Fu || p[2] != 0xAA0003FEu) {
            continue;
        }
        int br = -1;
        int maxk = 8;
        if (off + static_cast<size_t>(maxk) * 4 > size) {
            maxk = static_cast<int>((size - off) / 4);
        }
        for (int k = 3; k < maxk; ++k) {
            if ((p[k] & 0xFFFFFC1Fu) == 0xD61F0000u) {
                br = k;
                break;
            }
        }
        int tail = (br >= 0) ? br + 1 : 3;
        int extra = 0;
        bool wrote = true;
        for (int back = 1; back <= 10; ++back) {
            if (off < static_cast<size_t>(back) * 4) break;
            uint32_t *prev = p - back;
            if (!is_crash_addr_mov(*prev)) continue;
            if (!poke_u32(prev, kNop)) {
                wrote = false;
                break;
            }
            ++extra;
        }
        if (wrote) {
            for (int i = 0; i < tail; ++i) {
                if (!poke_u32(p + i, kNop)) {
                    wrote = false;
                    break;
                }
            }
        }
        if (!wrote) continue;
        LOGI("noped sp-zero suicide at %p (tail=%d extra=%d)", static_cast<void *>(p), tail, extra);
        ++patched;
        off += static_cast<size_t>(tail) * 4;
    }
    return patched;
}

static int gInlineSuicideNoped = 0;

static int nop_sp_zero_suicide_from_maps();

static int nop_sp_zero_suicide_loaded() {
    SegList sl{kDexHelperSo, {}, 0};
    dl_iterate_phdr(phdr_segs_cb, &sl);
    int total = 0;
    for (int i = 0; i < sl.n; ++i) {
        total += nop_sp_zero_suicide_range(sl.segs[i].start, sl.segs[i].size);
    }
    if (total > 0) {
        gInlineSuicideNoped += total;
        LOGI("noped %d inline sp-zero suicide gadget(s)", total);
    }
    return total;
}

// 建行在扩展工商模块之前走的就是这条：把 isHooked / 自毁入口改成 ret 0，
// JNI_OnLoad 按正常 ABI 返回。不能改成“跳回 LoadNativeLibrary 并手填寄存器”，
// 那会把 x24 留成 0x40，ART 接着 ldr [x24,#8] 在 0x48 空指针闪退。
void patch_dexhelper_legacy(void *handle) {
    uintptr_t bias = so_bias(kDexHelperSo);
    void *isHooked = nullptr;
    if (handle != nullptr) {
        isHooked = dlsym(handle, kIsHookedSym);
    }
    if (isHooked == nullptr && bias != 0) {
        isHooked = reinterpret_cast<void *>(bias + kIsHookedOffset);
    }
    if (!gPatchedIsHooked && patch_ret0_at(isHooked, "isHooked")) {
        gPatchedIsHooked = true;
    }
    if (!gPatchedIsHooked && bias != 0) {
        if (patch_ret0_at(reinterpret_cast<void *>(bias + kIsHookedOffset), "isHooked.off")) {
            gPatchedIsHooked = true;
        }
    }
    if (!gPatchedSuicide && bias != 0) {
        if (patch_ret0_at(reinterpret_cast<void *>(bias + kSuicideOffset), "sub_31C64")) {
            gPatchedSuicide = true;
        }
    }
}

void patch_dexhelper(void *handle) {
    if (gBypassMode != 2) {
        patch_dexhelper_legacy(handle);
        return;
    }
    uintptr_t bias = so_bias(kDexHelperSo);

    // ─── 广发银行（CGB）专用补丁 ───────────────────────────────────────────────
    // 根因分析（2026-12-22 tombstone）：
    //   CGB 的 DexHelper 检测代码在执行 "movz x0,#0x088c; br x0" 自毁之前，
    //   会清零 callee-saved 寄存器（x25=0, x21/x22=DexHelper内部地址）。
    //   SIGSEGV handler 通过 try_return_from_jni_onload 恢复到 LoadNativeLibrary 后，
    //   LoadNativeLibrary 本地变量 self=Thread::Current() 读取到 null（x25 未恢复），
    //   调用 SetClassLoaderOverride(null, loader) → 再次 SIGSEGV。
    // 修复：直接修补 isHooked 返回 0（未钩），使检测代码从不运行，不污染寄存器。
    // 注意：ICBC 版 patch 后会触发 DexHelper 代码完整性检测 → syscall SIGKILL。
    //       工商继续走 SIGSEGV handler 路径（工商自毁使用 EOR LR 模式，handler 可干净处理）。
    //       CGB 的 DexHelper 二进制（983837 字节）经测试不触发 SIGKILL。
    if (proc_is_cgb()) {
        void *isHooked = nullptr;
        if (handle != nullptr) { isHooked = dlsym(handle, kIsHookedSym); }
        if (isHooked == nullptr && bias != 0) {
            isHooked = reinterpret_cast<void*>(bias + kIsHookedOffset);
        }
        if (!gPatchedIsHooked && patch_ret0_at(isHooked, "isHooked.cgb")) {
            gPatchedIsHooked = true;
        }
        if (!gPatchedIsHooked && bias != 0) {
            if (patch_ret0_at(reinterpret_cast<void*>(bias + kIsHookedOffset),
                              "isHooked.cgb.off")) {
                gPatchedIsHooked = true;
            }
        }
        if (!gPatchedSuicide && bias != 0) {
            if (patch_ret0_at(reinterpret_cast<void*>(bias + kSuicideOffset),
                              "sub_31C64.cgb")) {
                gPatchedSuicide = true;
            }
        }
    }
    // ──────────────────────────────────────────────────────────────────────────

    // 以下为其他银行（工商/中行/农行）的 Mode 2 路径：
    // 不改 DexHelper 指令。工商这版会在代码被 NOP 之后直接 syscall SIGKILL，
    // 进程比自毁跳转死得更快。自毁留给 SIGSEGV 处理，把主线程送回调用方。

    // ③ 运行时内存扫描自毁函数（适配各银行 DexHelper；偏移无关，扫指令模式）
    if (!gPatchedSuicide) {
        int found = scan_and_patch_suicide_in_memory();
        if (found > 0) {
            gPatchedSuicide = true;
        }
    } else {
        scan_and_patch_suicide_in_memory();
    }

    // ③b SP-zero 自毁扫描（广发等使用 MOVZ X0,#addr; MOV SP,X0; MOV X30,X0 模式）
    // CLR_LR 扫描找不到时回落到此路径
    if (!gPatchedSuicide) {
        int found = nop_sp_zero_suicide_loaded();
        if (found > 0) {
            gPatchedSuicide = true;
        }
    } else {
        nop_sp_zero_suicide_loaded();
    }

    // ④ 同步替换已知自毁 GOT 偏移（ICBC/BOC/ABC/CGB DexHelper v2）-- 临时注释诊断
    // (see below: 临时 disabled)
    // 重要：此步骤必须同步（不可延迟），因为 JNI_OnLoad 刚返回时
    // timer thread 刚被创建还未被 OS 调度，此时替换 GOT slot
    // 确保 timer thread 读到的是我们的 stub 而不是原始自毁函数。
    // 20ms 延迟线程反而让 timer thread 有时间缓存原始指针。
    // NOTE: 临时注释掉 GOT sync patch，诊断 ART corruption 来源
    // if (bias != 0) {
    //     uintptr_t stub_addr = reinterpret_cast<uintptr_t>(&youzeng_suicide_bypass_stub);
    //     static const uintptr_t kSuicideGot[] = { 0xFC850, 0xFC930 };
    //     for (uintptr_t off : kSuicideGot) {
    //         uintptr_t *slot = reinterpret_cast<uintptr_t *>(bias + off);
    //         uintptr_t  val  = *slot;
    //         LOGI("sync patch: GOT[base+0x%lx]=0x%lx (bias=0x%lx)", off, val, bias);
    //         if (val != 0 && val != stub_addr) { *slot = stub_addr; LOGI("sync patch: -> stub replaced"); }
    //     }
    // }
}

void try_patch_dexhelper(void *handle) {
    std::lock_guard<std::mutex> lock(gPatchMu);
    if (gPatchedIsHooked && gPatchedSuicide) {
        return;
    }
    uintptr_t bias = so_bias(kDexHelperSo);
    if (handle == nullptr) {
        handle = dlopen(kDexHelperSo, RTLD_NOLOAD);
        if (handle == nullptr && bias != 0) {
            handle = dlopen(kDexHelperSo, RTLD_NOW);
        }
    }
    patch_dexhelper(handle);
}

void patch_mp(void *handle) {
    uintptr_t bias = so_bias(kMpSo);
    if (handle != nullptr) {
        patch_ret1_at(dlsym(handle, kVerifyAppSym), "verifyApp.sym");
    }
    if (bias != 0 && patch_ret1_at(reinterpret_cast<void *>(bias + kVerifyAppOffset), "verifyApp")) {
        gPatchedVerifyApp = true;
    }
}

void try_patch_mp(void *handle) {
    std::lock_guard<std::mutex> lock(gPatchMu);
    if (gPatchedVerifyApp) {
        return;
    }
    uintptr_t bias = so_bias(kMpSo);
    if (handle == nullptr) {
        handle = dlopen(kMpSo, RTLD_NOLOAD);
        if (handle == nullptr && bias != 0) {
            handle = dlopen(kMpSo, RTLD_NOW);
        }
    }
    patch_mp(handle);
}

// ─── pthread_create hook（保留但改为辅助机制，主防线改为 SIGSEGV handler） ──
static std::atomic<bool> gDexLoading{false};

struct DexThreadArg {
    void *(*fn)(void *);
    void *arg;
};

static void *dex_thread_wrapper(void *a) {
    while (gDexLoading.load(std::memory_order_acquire)) {
        struct timespec ts = {0, 500'000};  // 0.5ms
        nanosleep(&ts, nullptr);
    }
    auto *ta = static_cast<DexThreadArg *>(a);
    auto fn  = ta->fn;
    auto arg = ta->arg;
    delete ta;
    return fn(arg);
}

using PthreadCreateFn = int (*)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
static PthreadCreateFn gOrigPthreadCreate = nullptr;

static int my_pthread_create(pthread_t *thr, const pthread_attr_t *attr,
                              void *(*fn)(void *), void *arg) {
    if (gDexLoading.load(std::memory_order_acquire)) {
        auto *ta = new DexThreadArg{fn, arg};
        return gOrigPthreadCreate(thr, attr, dex_thread_wrapper, ta);
    }
    return gOrigPthreadCreate(thr, attr, fn, arg);
}

struct PthreadHook {
    void *target = nullptr;
    uint8_t orig[16]{};
};
static PthreadHook gPthreadHook;

// ─── SIGSEGV handler：拦截 DexHelper 自毁崩溃 ────────────────────────────────
// DexHelper 自毁函数特征：在极小地址执行（PC < 0x10000），如 0x27、0x88c、0x13dc。
// 信号处理器检测到此类崩溃时调用 pthread_exit 来静默结束 timer thread，
// 主进程继续运行。
static struct sigaction gOldSigsegv;
static struct sigaction gOldSigbus;
static struct sigaction gOldSigill;

// 进程类型缓存：-1=未知（zygote继承），0=非目标进程，1=目标进程
// 在 handler 里首次调用时确定并缓存，避免重复读 cmdline。
// 允许 Zygote 安装 handler，fork 出来的进程各自懒初始化此值。
static std::atomic<int> gProcessIsTarget{-1};

// 供 signal handler 使用的 cmdline 缓存（不可在 signal handler 里分配堆内存）
static char gCmdlineBuf[256];
static bool gCmdlineBufReady = false;
// 进程主线程 tid（bangcle_ctor 在 Zygote 中捕获；fork 后在第一次 SIGSEGV 时修正为目标进程主线程 TID）
static pid_t gMainTid = 0;

// 在 signal handler 里安全检查进程是否为 bypass 目标。
// 使用 syscall 而非 libc 包装，确保 async-signal-safe。
static void check_and_cache_process_target() {
    char buf[256] = {};
    int fd = static_cast<int>(syscall(SYS_openat, AT_FDCWD,
                                      "/proc/self/cmdline", O_RDONLY | O_CLOEXEC, 0));
    if (fd >= 0) {
        syscall(SYS_read, fd, buf, sizeof(buf) - 1);
        syscall(SYS_close, fd);
    }
    bool target = (strstr(buf, "com.cgbchina.xpt")       != nullptr ||
                   strstr(buf, "com.icbc")               != nullptr ||
                   strstr(buf, "com.chinamworld.bocmbci") != nullptr ||
                   strstr(buf, "com.android.bankabc")    != nullptr ||
                   strstr(buf, "com.chinamworld.main")   != nullptr);
    gProcessIsTarget.store(target ? 1 : 0, std::memory_order_release);
    if (target) {
        // bangcle_ctor() 在 Zygote 中运行，gMainTid 被设置为 Zygote 的 TID（非目标进程主线程）。
        // fork 出目标进程后第一次进入信号处理函数时在此修正：
        // Android 进程主线程的 TID == PID。
        pid_t cur_tid = static_cast<pid_t>(syscall(SYS_gettid));
        pid_t cur_pid = static_cast<pid_t>(syscall(SYS_getpid));
        if (cur_tid == cur_pid) {
            gMainTid = cur_tid;  // 更正为目标进程的真实主线程 TID
        }
    }
}
// 缓存 libart.so / DexHelper bias；signal handler 里不可调 dl_iterate_phdr
static uintptr_t gLibartBiasCache    = 0;
// DexHelper 自毁恢复时，从 LoadNativeLibrary 里扫到的 BLR+4（SetClassLoaderOverride 调用点后一条）
// SIGILL 在 SetClassLoaderOverride 里失败时用此地址直接跳回 LoadNativeLibrary 继续执行
static volatile uintptr_t gSetClassLoaderReturn = 0;
static uintptr_t gSelfLo = 0;
static uintptr_t gSelfHi = 0;
static uintptr_t gQuickToInterp = 0;
static uintptr_t gDexHelperBiasCache = 0;
// ART crash skip 计数，防止无限循环（每个线程独立）
static thread_local int gArtSkipCount = 0;
// 是否为子进程（:push / :tools 等）；子进程主线程自毁直接 exit_group，不尝试恢复
static bool gIsSubProcess = false;

// ─── 全局缓冲区（供 signal handler 使用，避免栈溢出） ──────────────────────────
// 信号处理器中不能分配大型栈帧，使用静态全局缓冲区。
// 注意：这些缓冲区只在主线程 SIGSEGV handler 中使用，非线程安全，
// 但 SIGSEGV 在同线程内不会重入，安全可用。
static char gMapsBuf[2048];      // 读取 /proc/self/maps 的分块缓冲
static char gMapsLineBuf[512];   // 单行解析缓冲（路径最长约 300 字符）
static char gMapsFilePath[512];  // 提取到的文件路径

// class_data_item 恢复缓冲区：DexHelper 不仅损坏了 class_data_off 指针，
// 还覆写了该偏移处的原始 class_data_item 字节。
// 我们从磁盘文件读取原始字节到此缓冲区，让 ClassAccessor 读取正确数据。
// 16KB 足以容纳绝大多数类的 class_data_item（方法最多的类通常也 < 8KB）。
// 注意：已废弃 gClassDataBuf 方法；现改用 in-place patch 方式。
static constexpr size_t kClassDataBufSize = 16384;
static uint8_t gClassDataBuf[kClassDataBufSize];  // 保留（供诊断）

// 从 /proc/self/maps 找到 dex_begin 所在映射的 (文件路径, 文件内偏移)，
// 然后从原始文件中读取完整的 class_def_item（32字节），
// 填充 out_class_data_off 和 out_annotations_off。
// DexHelper 只修改内存映射，不改磁盘文件，故文件中保存着原始正确值。
// 成功返回 true，失败返回 false。
static bool try_read_class_def_item_from_file(
        uintptr_t dex_begin,
        uint32_t  class_def_idx,
        uint32_t  class_defs_off,
        uint32_t  class_defs_size,
        uint32_t *out_class_data_off,
        uint32_t *out_annotations_off) {

    if (!out_class_data_off || !out_annotations_off) return false;
    if (class_def_idx >= class_defs_size) return false;

    // ── Step 1: 解析 /proc/self/maps，找到包含 dex_begin 的文件映射 ──
    int maps_fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY, 0);
    if (maps_fd < 0) return 0;

    uint64_t file_base_offset = 0;   // 文件中 dex_begin 对应的偏移量
    bool     found            = false;

    int buf_pos = 0, buf_len = 0;
    bool eof = false;

    while (!found && !eof) {
        // 逐行读取 maps 文件
        int line_len = 0;

        while (line_len < (int)sizeof(gMapsLineBuf) - 1) {
            if (buf_pos >= buf_len) {
                buf_len = (int)syscall(SYS_read, maps_fd, gMapsBuf, (int)sizeof(gMapsBuf));
                buf_pos = 0;
                if (buf_len <= 0) { eof = true; break; }
            }
            char c = gMapsBuf[buf_pos++];
            gMapsLineBuf[line_len++] = c;
            if (c == '\n') break;
        }
        if (line_len == 0) break;
        gMapsLineBuf[line_len] = '\0';

        // 解析行格式: "start-end perms offset dev inode [path]\n"
        // 举例: "7abc000000-7abd000000 r--p 00050000 fd:04 123456 /data/app/.../base.vdex"
        const char *p = gMapsLineBuf;

        // parse_hex: 从 p 读取十六进制数，停在第一个非十六进制字符处
        auto parse_hex = [](const char *&pp) -> uint64_t {
            uint64_t v = 0;
            while (*pp) {
                char c2 = *pp;
                if (c2 >= '0' && c2 <= '9')      { v = v * 16 + (uint64_t)(c2 - '0'); pp++; }
                else if (c2 >= 'a' && c2 <= 'f') { v = v * 16 + (uint64_t)(c2 - 'a' + 10); pp++; }
                else if (c2 >= 'A' && c2 <= 'F') { v = v * 16 + (uint64_t)(c2 - 'A' + 10); pp++; }
                else break;
            }
            return v;
        };
        // skip_nonspace: 跳过非空白字符（到达空白或行尾）
        auto skip_nonspace = [](const char *&pp) {
            while (*pp && *pp != ' ' && *pp != '\t' && *pp != '\n') pp++;
        };
        // skip_spaces: 跳过空白字符
        auto skip_spaces = [](const char *&pp) {
            while (*pp == ' ' || *pp == '\t') pp++;
        };
        // skip_field: 跳过当前字段（包括前导空白）
        // 适用于 parse_hex 或 skip_nonspace 之后，p 位于字段分隔空白处
        auto skip_field = [&](const char *&pp) {
            skip_spaces(pp);       // 跳过分隔空白
            skip_nonspace(pp);     // 跳过字段内容
        };

        uint64_t line_start = parse_hex(p);     // p 停在 '-'
        if (*p != '-') continue;
        p++;                                    // 跳过 '-'
        uint64_t line_end = parse_hex(p);       // p 停在第一个空白
        skip_field(p);                          // 跳过 perms (e.g. "r--p")
        skip_spaces(p);                         // p 位于 offset 起始
        uint64_t line_offset = parse_hex(p);    // p 停在空白
        skip_field(p);                          // 跳过 dev (e.g. "fd:04")
        skip_spaces(p);                         // p 位于 inode 起始
        skip_nonspace(p);                       // 跳过 inode 数字
        skip_spaces(p);                         // 跳过 inode 后的空白，p 位于路径起始（或换行）

        // 提取路径（去掉换行）
        int plen = 0;
        while (*p && *p != '\n' && *p != '\r' && plen < (int)sizeof(gMapsFilePath) - 1) {
            gMapsFilePath[plen++] = *p++;
        }
        gMapsFilePath[plen] = '\0';

        // 检查 dex_begin 是否在此映射范围内，且是真实文件（路径以 '/' 开头）
        if (plen > 0 && gMapsFilePath[0] == '/' &&
            (uintptr_t)line_start <= dex_begin && dex_begin < (uintptr_t)line_end) {
            // 文件偏移 = line_offset + (dex_begin - line_start)
            file_base_offset = line_offset + (dex_begin - (uintptr_t)line_start);
            found = true;
        }
    }

    syscall(SYS_close, maps_fd);
    if (!found) {
        LOGI("ClassAccessor: maps lookup failed for dex_begin=0x%lx", dex_begin);
        return false;
    }

    // ── Step 2: 从文件中读取完整 class_def_item（32字节）──
    int file_fd = (int)syscall(SYS_openat, AT_FDCWD, gMapsFilePath, O_RDONLY, 0);
    if (file_fd < 0) {
        LOGI("ClassAccessor: open file failed: %s", gMapsFilePath);
        return false;
    }

    // class_def_item 在文件中的位置
    uint64_t cdi_file_pos = file_base_offset
                          + (uint64_t)class_defs_off
                          + (uint64_t)class_def_idx * 32;

    // 读取整个 32 字节的 class_def_item
    uint32_t cdi[8];   // 32 bytes = 8 uint32
    ssize_t  nread = (ssize_t)syscall(SYS_pread64, file_fd, cdi, 32, (off_t)cdi_file_pos);
    syscall(SYS_close, file_fd);

    if (nread != 32) {
        LOGI("ClassAccessor: pread class_def_item failed pos=0x%llx nread=%d",
             (unsigned long long)cdi_file_pos, (int)nread);
        return false;
    }

    // class_def_item 布局 (32 bytes):
    //   uint32  [0]: class_idx (uint16) + padding
    //   uint32  [1]: access_flags
    //   uint32  [2]: superclass_idx (uint16) + padding
    //   uint32  [3]: interfaces_off
    //   uint32  [4]: source_file_idx
    //   uint32  [5]: annotations_off  ← [+0x14]
    //   uint32  [6]: class_data_off   ← [+0x18]
    //   uint32  [7]: static_values_off
    *out_annotations_off = cdi[5];   // +0x14
    *out_class_data_off  = cdi[6];   // +0x18

    LOGI("ClassAccessor: file=%s idx=%u annotations_off=0x%x class_data_off=0x%x",
         gMapsFilePath, class_def_idx, *out_annotations_off, *out_class_data_off);

    return (*out_class_data_off > 0);
}

static struct sigaction *old_action_for(int sig) {
    if (sig == SIGBUS) return &gOldSigbus;
    if (sig == SIGILL) return &gOldSigill;
    return &gOldSigsegv;
}

static void forward_to_original(int sig, siginfo_t *info, void *uctx) {
    struct sigaction *old = old_action_for(sig);
    if ((old->sa_flags & SA_SIGINFO) && old->sa_sigaction) {
        old->sa_sigaction(sig, info, uctx);
        return;
    }
    if (old->sa_handler != SIG_DFL && old->sa_handler != SIG_IGN && old->sa_handler != nullptr) {
        old->sa_handler(sig);
        return;
    }
    struct sigaction dfl{};
    dfl.sa_handler = SIG_DFL;
    sigaction(sig, &dfl, nullptr);
    syscall(SYS_tgkill, syscall(SYS_getpid), syscall(SYS_gettid), sig);
}

static bool safe_read_bytes(uintptr_t addr, void *buf, size_t len) {
    if (addr < 0x10000 || len == 0) return false;
    struct iovec local_iov {buf, len};
    struct iovec remote_iov {reinterpret_cast<void *>(addr), len};
    ssize_t n = syscall(__NR_process_vm_readv, syscall(SYS_getpid),
                        &local_iov, 1, &remote_iov, 1, 0);
    return n == static_cast<ssize_t>(len);
}

// 用 process_vm_writev 写自身内存：不会因只读/未映射页触发 SIGSEGV，适合在信号处理器里用。
static bool safe_write_bytes(uintptr_t addr, const void *buf, size_t len) {
    if (addr < 0x10000 || len == 0) return false;
    struct iovec local_iov {const_cast<void *>(buf), len};
    struct iovec remote_iov {reinterpret_cast<void *>(addr), len};
    ssize_t n = syscall(__NR_process_vm_writev, syscall(SYS_getpid),
                        &local_iov, 1, &remote_iov, 1, 0);
    return n == static_cast<ssize_t>(len);
}

static bool looks_like_return_addr(uintptr_t addr) {
    if (addr < 0x10000 || (addr & 3) != 0) return false;
    uint32_t prev = 0;
    if (!safe_read_bytes(addr - 4, &prev, sizeof(prev))) return false;
    if ((prev & 0xFC000000u) == 0x94000000u) return true;
    if ((prev & 0xFFFFFC1Fu) == 0xD63F0000u) return true;
    return false;
}

// 信号处理器里不能调用 dl_iterate_phdr。直接扫 maps，把已解密的自毁指令 NOP 掉。
static int __attribute__((unused)) nop_sp_zero_suicide_from_maps() {
    int fd = static_cast<int>(syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY, 0));
    if (fd < 0) return 0;
    char buf[1024];
    char line[512];
    int line_len = 0;
    int total = 0;
    bool eof = false;
    while (!eof) {
        ssize_t n = syscall(SYS_read, fd, buf, sizeof(buf));
        if (n <= 0) break;
        for (ssize_t i = 0; i < n; ++i) {
            char c = buf[i];
            if (line_len < static_cast<int>(sizeof(line)) - 1) line[line_len++] = c;
            if (c != '\n') continue;
            line[line_len] = '\0';
            if (std::strstr(line, "libDexHelper.so") != nullptr &&
                (std::strstr(line, "r-xp") != nullptr || std::strstr(line, "rwxp") != nullptr)) {
                uintptr_t lo = 0;
                uintptr_t hi = 0;
                const char *p = line;
                auto hex = [](const char *&pp) -> uintptr_t {
                    uintptr_t v = 0;
                    while (*pp) {
                        char ch = *pp;
                        if (ch >= '0' && ch <= '9') { v = (v << 4) + static_cast<uintptr_t>(ch - '0'); ++pp; }
                        else if (ch >= 'a' && ch <= 'f') { v = (v << 4) + static_cast<uintptr_t>(ch - 'a' + 10); ++pp; }
                        else if (ch >= 'A' && ch <= 'F') { v = (v << 4) + static_cast<uintptr_t>(ch - 'A' + 10); ++pp; }
                        else break;
                    }
                    return v;
                };
                lo = hex(p);
                if (*p == '-') {
                    ++p;
                    hi = hex(p);
                }
                if (hi > lo) total += nop_sp_zero_suicide_range(lo, hi - lo);
            }
            line_len = 0;
        }
    }
    syscall(SYS_close, fd);
    if (total > 0) gInlineSuicideNoped += total;
    return total;
}

// 主线程自毁时 SP/LR 已被清零，x29 还在。栈上的返回地址可能带 TBI/PAC 高位，
// 上一跳也不一定是 BL。顺着 FP 链回到调用方，避免把主线程永久挂起。
static uintptr_t untag_ptr(uintptr_t addr) {
    return addr & 0x00FFFFFFFFFFFFFFULL;
}

struct ExecMap {
    uintptr_t lo;
    uintptr_t hi;
    uint8_t kind;  // bit0 exec, bit1 linker, bit2 DexHelper
};

static int load_exec_maps(ExecMap *out, int cap) {
    int fd = static_cast<int>(syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY, 0));
    if (fd < 0) return 0;
    char buf[1024];
    char line[512];
    int line_len = 0;
    int nout = 0;
    while (nout < cap) {
        ssize_t n = syscall(SYS_read, fd, buf, sizeof(buf));
        if (n <= 0) break;
        for (ssize_t i = 0; i < n && nout < cap; ++i) {
            char c = buf[i];
            if (line_len < static_cast<int>(sizeof(line)) - 1) line[line_len++] = c;
            if (c != '\n') continue;
            line[line_len] = '\0';
            line_len = 0;
            if (std::strstr(line, "r-xp") == nullptr && std::strstr(line, "rwxp") == nullptr) {
                continue;
            }
            const char *p = line;
            uintptr_t lo = 0;
            uintptr_t hi = 0;
            auto hex = [](const char *&pp) -> uintptr_t {
                uintptr_t v = 0;
                while (*pp) {
                    char ch = *pp;
                    if (ch >= '0' && ch <= '9') { v = (v << 4) + static_cast<uintptr_t>(ch - '0'); ++pp; }
                    else if (ch >= 'a' && ch <= 'f') { v = (v << 4) + static_cast<uintptr_t>(ch - 'a' + 10); ++pp; }
                    else if (ch >= 'A' && ch <= 'F') { v = (v << 4) + static_cast<uintptr_t>(ch - 'A' + 10); ++pp; }
                    else break;
                }
                return v;
            };
            lo = hex(p);
            if (*p != '-') continue;
            ++p;
            hi = hex(p);
            if (hi <= lo) continue;
            uint8_t kind = 1;
            if (std::strstr(line, "linker") != nullptr) kind = static_cast<uint8_t>(kind | 2);
            if (std::strstr(line, "libDexHelper.so") != nullptr) kind = static_cast<uint8_t>(kind | 4);
            out[nout++] = ExecMap{lo, hi, kind};
        }
    }
    syscall(SYS_close, fd);
    return nout;
}

static int exec_kind_at(const ExecMap *maps, int n, uintptr_t addr) {
    for (int i = 0; i < n; ++i) {
        if (addr >= maps[i].lo && addr < maps[i].hi) return maps[i].kind;
    }
    return 0;
}

static bool classify_return(uintptr_t raw, const ExecMap *maps, int nmaps,
                            uintptr_t *lr_out, bool *linker) {
    uintptr_t addr = untag_ptr(raw);
    if (addr < 0x10000 || (addr & 3) != 0) return false;
    int kind = exec_kind_at(maps, nmaps, addr);
    if (kind == 0 && !looks_like_return_addr(addr)) return false;
    *lr_out = addr;
    *linker = (kind & 2) != 0;
    return true;
}

static bool decode_stp64(uint32_t ins, int *rt, int *rt2, int *rn, int *off, bool *writeback) {
    uint32_t top = ins & 0xFFC00000u;
    if (top != 0xA9000000u && top != 0xA9800000u) return false;
    *writeback = top == 0xA9800000u;
    int32_t imm7 = static_cast<int32_t>((ins >> 15) & 0x7F);
    if (imm7 & 0x40) imm7 -= 0x80;
    *off = imm7 * 8;
    *rt2 = static_cast<int>((ins >> 10) & 31u);
    *rn = static_cast<int>((ins >> 5) & 31u);
    *rt = static_cast<int>(ins & 31u);
    return true;
}

// 自毁把 x19–x28 留在函数里，直接跳回 JNI_OnLoad 的下一条会用脏的 x20。
// 顺着刚执行的自毁指令找到函数序言，把当时压栈的被调用者保存寄存器填回去。
static int restore_callee_saved(ucontext_t *uc, uintptr_t live_fp, uintptr_t fault, uintptr_t *sp_out) {
    if (live_fp < 0x10000) return 0;
    ExecMap maps[256];
    int nmaps = load_exec_maps(maps, 256);
    uintptr_t gadget = 0;
    for (int mi = 0; mi < nmaps && gadget == 0; ++mi) {
        if ((maps[mi].kind & 4) == 0) continue;
        uintptr_t lo = maps[mi].lo;
        uintptr_t hi = maps[mi].hi;
        uint32_t buf[1024];
        for (uintptr_t p = lo; p + 32 < hi && gadget == 0; ) {
            size_t nbyte = 4096;
            if (p + nbyte > hi) nbyte = static_cast<size_t>(hi - p);
            nbyte &= ~static_cast<size_t>(3);
            if (nbyte < 32 || !safe_read_bytes(p, buf, nbyte)) {
                p += 4096;
                continue;
            }
            size_t nw = nbyte / 4;
            for (size_t k = 0; k + 3 < nw; ++k) {
                if (buf[k] != 0xD2800000u || buf[k + 1] != 0x9100001Fu || buf[k + 2] != 0xAA0003FEu) {
                    continue;
                }
                // 崩溃地址的 movz/movk 在这三条指令前面。
                bool hit = false;
                size_t from = k > 8 ? k - 8 : 0;
                for (size_t j = from; j < k; ++j) {
                    uint32_t ins = buf[j];
                    uint32_t top = ins & 0xFF800000u;
                    uint32_t topk = ins & 0xFFE00000u;
                    bool mov = top == 0xD2800000u || top == 0x52800000u ||
                               topk == 0xF2800000u || topk == 0xF2A00000u ||
                               topk == 0x72800000u || topk == 0x72A00000u;
                    if (!mov) continue;
                    if (((ins >> 5) & 0xFFFFu) == (fault & 0xFFFFu)) hit = true;
                }
                if (hit) {
                    gadget = p + k * 4;
                    break;
                }
            }
            p += (nbyte > 32) ? nbyte - 32 : nbyte;
        }
    }
    if (gadget < 0x3000) {
        LOGW("prologue restore: gadget for fault=0x%lx not found", fault);
        return 0;
    }

    uintptr_t stp_at = 0;
    for (int back = 0; back < 0x3000 && stp_at == 0; back += 0x200) {
        uintptr_t addr = gadget - static_cast<uintptr_t>(back) - 0x200;
        uint32_t tmp[128];
        if (!safe_read_bytes(addr, tmp, sizeof(tmp))) continue;
        for (int i = 127; i >= 0; --i) {
            int rt = 0, rt2 = 0, rn = 0, off = 0;
            bool wb = false;
            if (!decode_stp64(tmp[i], &rt, &rt2, &rn, &off, &wb)) continue;
            if (rn == 31 && rt == 29 && rt2 == 30) {
                stp_at = addr + static_cast<uintptr_t>(i) * 4;
                break;
            }
        }
    }
    if (stp_at == 0) {
        LOGW("prologue restore: no stp fp/lr before gadget=0x%lx", gadget);
        return 0;
    }

    uint32_t seq[40];
    uintptr_t seq_at = stp_at >= 32 ? stp_at - 32 : stp_at;
    if (!safe_read_bytes(seq_at, seq, sizeof(seq))) return 0;
    int stp_i = static_cast<int>((stp_at - seq_at) / 4);
    int begin = stp_i;
    for (int i = stp_i - 1; i >= 0 && i >= stp_i - 6; --i) {
        if ((seq[i] & 0xFF8003FFu) == 0xD10003FFu) {
            begin = i;
            break;
        }
    }

    int sp = 0;
    int fp_off = 0x7fffffff;
    struct Save { int reg; int off; };
    Save saves[24];
    int ns = 0;
    for (int i = begin; i < 40; ++i) {
        uint32_t ins = seq[i];
        if ((ins & 0xFF8003FFu) == 0xD10003FFu) {
            uint32_t imm = (ins >> 10) & 0xFFF;
            if ((ins >> 22) & 1u) imm <<= 12;
            sp -= static_cast<int>(imm);
            continue;
        }
        if ((ins & 0xFF8003FFu) == 0x910003FDu) {
            uint32_t imm = (ins >> 10) & 0xFFF;
            if ((ins >> 22) & 1u) imm <<= 12;
            fp_off = sp + static_cast<int>(imm);
            continue;
        }
        int rt = 0, rt2 = 0, rn = 0, off = 0;
        bool wb = false;
        if (decode_stp64(ins, &rt, &rt2, &rn, &off, &wb) && rn == 31) {
            if (wb) sp += off;
            int at = wb ? sp : sp + off;
            int regs[2] = {rt, rt2};
            int extra[2] = {0, 8};
            for (int r = 0; r < 2 && ns < 24; ++r) {
                if (regs[r] >= 19 && regs[r] <= 30) {
                    saves[ns++] = Save{regs[r], at + extra[r]};
                }
            }
            continue;
        }
        if (ins == 0xD503233Fu) continue;
        if (i > stp_i + 12 && fp_off != 0x7fffffff) break;
    }
    if (fp_off == 0x7fffffff) return 0;

    uintptr_t entry = live_fp - static_cast<intptr_t>(fp_off);
    *sp_out = entry;
    int n = 0;
    for (int i = 0; i < ns; ++i) {
        uint64_t val = 0;
        if (!safe_read_bytes(entry + static_cast<intptr_t>(saves[i].off), &val, sizeof(val))) continue;
        uc->uc_mcontext.regs[saves[i].reg] = val;
        ++n;
    }
    LOGI("prologue restore: gadget=0x%lx entry=0x%lx saved=%d x20=0x%llx",
         gadget, entry, n,
         static_cast<unsigned long long>(uc->uc_mcontext.regs[20]));
    return n + 1;
}

static bool decode_adrp(uint32_t ins, uintptr_t pc, int *rd, uintptr_t *page) {
    if ((ins & 0x9F000000u) != 0x90000000u) return false;
    *rd = static_cast<int>(ins & 31u);
    int64_t immlo = (ins >> 29) & 3;
    int64_t immhi = (ins >> 5) & 0x7ffff;
    int64_t imm = (immhi << 2) | immlo;
    if (imm & (1LL << 20)) imm -= (1LL << 21);
    *page = (pc & ~static_cast<uintptr_t>(0xFFF)) + static_cast<uintptr_t>(imm << 12);
    return true;
}

static bool decode_ldr_uoff(uint32_t ins, int *rt, int *rn, int *off) {
    if ((ins & 0xFFC00000u) != 0xF9400000u) return false;
    *rt = static_cast<int>(ins & 31u);
    *rn = static_cast<int>((ins >> 5) & 31u);
    *off = static_cast<int>(((ins >> 10) & 0xFFFu) * 8u);
    return true;
}

static bool decode_ldur64(uint32_t ins, int *rt, int *rn, int *off) {
    if ((ins & 0xFFE00C00u) != 0xF8400000u) return false;
    *rt = static_cast<int>(ins & 31u);
    *rn = static_cast<int>((ins >> 5) & 31u);
    int imm = static_cast<int>((ins >> 12) & 0x1FFu);
    if (imm & 0x100) imm -= 0x200;
    *off = imm;
    return true;
}

static bool looks_like_jnienv(uintptr_t env) {
    env = untag_ptr(env);
    if (env < 0x10000 || (env & 7) != 0) return false;
    uint64_t fns = 0;
    if (!safe_read_bytes(env, &fns, sizeof(fns))) return false;
    uintptr_t art = gLibartBiasCache;
    uintptr_t fnp = untag_ptr(static_cast<uintptr_t>(fns));
    if (art == 0 || fnp < art || fnp >= art + 0x3000000UL) return false;
    uint64_t mid = 0;
    if (!safe_read_bytes(env + 8, &mid, sizeof(mid))) return false;
    uintptr_t thread = untag_ptr(static_cast<uintptr_t>(mid));
    if (thread < 0x10000) return false;
    uint32_t word = 0;
    return safe_read_bytes(thread + 0x4d0, &word, sizeof(word));
}

// JNI_OnLoad 自毁不会按 AAPCS 还原被调用者寄存器。
// LoadNativeLibrary 在 blr 之后还要用 x20=JNIEnv、x24=运行时对象、x28=调用对象，
// 这三个值都还在它自己的栈帧或 libart 的全局槽里。
static void refill_jni_onload_regs(ucontext_t *uc, uintptr_t lr, uintptr_t sp, uintptr_t fp) {
    for (int back = 4; back <= 0x180; back += 4) {
        uint32_t ins = 0;
        int rt = 0, rn = 0, off = 0;
        if (!safe_read_bytes(lr - static_cast<uintptr_t>(back), &ins, sizeof(ins))) break;
        if (!decode_ldr_uoff(ins, &rt, &rn, &off) || rt != 20 || rn != 31) continue;
        uint64_t val = 0;
        if (!safe_read_bytes(sp + static_cast<uintptr_t>(off), &val, sizeof(val))) break;
        if (looks_like_jnienv(static_cast<uintptr_t>(val))) {
            uc->uc_mcontext.regs[20] = untag_ptr(static_cast<uintptr_t>(val));
        }
        break;
    }
    for (int back = 4; back <= 0x80; back += 4) {
        uint32_t ins = 0;
        int rt = 0, rn = 0, off = 0;
        if (!safe_read_bytes(lr - static_cast<uintptr_t>(back), &ins, sizeof(ins))) break;
        if (!decode_ldur64(ins, &rt, &rn, &off) || rt != 28 || rn != 29) continue;
        uint64_t val = 0;
        uintptr_t slot = static_cast<uintptr_t>(static_cast<intptr_t>(fp) + off);
        if (safe_read_bytes(slot, &val, sizeof(val))) {
            uintptr_t p = untag_ptr(static_cast<uintptr_t>(val));
            uint64_t vt = 0;
            if (p > 0x10000 && safe_read_bytes(p, &vt, sizeof(vt)) &&
                untag_ptr(static_cast<uintptr_t>(vt)) > 0x10000) {
                uc->uc_mcontext.regs[28] = p;
            }
        }
        break;
    }
    for (int back = 4; back <= 0x200; back += 4) {
        uint32_t a = 0, b = 0;
        uintptr_t at = lr - static_cast<uintptr_t>(back);
        if (!safe_read_bytes(at, &a, sizeof(a)) || !safe_read_bytes(at + 4, &b, sizeof(b))) continue;
        int rd = 0, rt = 0, rn = 0, off = 0;
        uintptr_t page = 0;
        if (!decode_adrp(a, at, &rd, &page) || rd != 24) continue;
        if (!decode_ldr_uoff(b, &rt, &rn, &off) || rt != 24 || rn != 24) continue;
        uint64_t val = 0;
        if (!safe_read_bytes(page + static_cast<uintptr_t>(off), &val, sizeof(val))) break;
        uintptr_t p = untag_ptr(static_cast<uintptr_t>(val));
        uint8_t flag = 0;
        if (p > 0x10000 && safe_read_bytes(p + 9, &flag, sizeof(flag))) {
            uc->uc_mcontext.regs[24] = p;
        }
        break;
    }
    // 函数入口用 tpidr_el0 当 x23 写入 canary。自毁把 x23 打脏后，
    // 出口的 stack_chk 会把 [x23,#0x28] 和帧上的 canary 比，对不上就 SIGABRT。
    // 同理：LoadNativeLibrary 把 Thread* 存在 x25（callee-saved）。
    // DexHelper 检测代码把 x25 清零后，从 JNI_OnLoad 返回，LoadNativeLibrary 用 x25
    // 调用 Thread::SetClassLoaderOverride → null dereference → SIGSEGV。
    // 恢复 x23 和 x25 均为 tpidr_el0（Android/ART 上 tpidr_el0 == Thread*）。
    uintptr_t tls = 0;
    asm volatile("mrs %0, tpidr_el0" : "=r"(tls));
    if (tls > 0x10000) {
        uc->uc_mcontext.regs[23] = tls;
        uc->uc_mcontext.regs[25] = tls;  // x25=Thread* for LoadNativeLibrary（旧版本）
    }

    // ---- 版本无关地修正 LoadNativeLibrary 返回后那次 self->SetClassLoaderOverride(old) ----
    // 不同 libart/机型里 self(=Thread*) 的落点不固定（某个 callee-saved 寄存器 or 栈槽）。
    // 从 resume 点(lr)前向扫，找目标是 SetClassLoaderOverride 的那条 bl（不是任意第一个 bl）：
    //   - 对每个 bl 解码目标地址，只有 target 落在 gLibartBiasCache+[0x890000,0x8A0000) 才采用
    //     （SetClassLoaderOverride 位于 liart+0x896340，同一 liart 版本固定）。
    //   - 找不到直接 bl 时用最后扫到的 blr 兜底。
    // 确认 call_at 后，回看最多 0x40 字节找 x0 的装配：mov x0,xN / ldr x0,[...] / ldur x0,[...]。
    if (tls > 0x10000) {
        uintptr_t call_at = 0;
        uintptr_t fallback_blr = 0;
        uintptr_t scan = lr;
        for (int i = 0; i < 64; ++i, scan += 4) {
            uint32_t ins = 0;
            if (!safe_read_bytes(scan, &ins, sizeof(ins))) break;
            if ((ins & 0xFC000000u) == 0x94000000u) {  // bl
                // 解码 bl 目标地址
                int64_t off26 = static_cast<int64_t>(ins & 0x03FFFFFFu);
                if (off26 & (1LL << 25)) off26 -= (1LL << 26);
                uintptr_t target = scan + static_cast<uintptr_t>(off26 << 2);
                // SetClassLoaderOverride 在 liart+[0x890000,0x8A0000) 区间内
                if (gLibartBiasCache != 0 &&
                    target >= gLibartBiasCache + 0x890000UL &&
                    target <  gLibartBiasCache + 0x8A0000UL) {
                    call_at = scan;
                    LOGI("refill: found SetClassLoaderOverride bl at 0x%lx target=0x%lx",
                         static_cast<unsigned long>(scan),
                         static_cast<unsigned long>(target));
                    break;
                }
                // 不是目标，继续
                continue;
            }
            if ((ins & 0xFFFFFC1Fu) == 0xD63F0000u) {  // blr（兜底）
                fallback_blr = scan;
            }
        }
        if (call_at == 0 && fallback_blr != 0) {
            call_at = fallback_blr;
            LOGI("refill: fallback blr at 0x%lx", static_cast<unsigned long>(call_at));
        }
        // 保存 LoadNativeLibrary 侧的 BLR+4 作为 SetClassLoaderOverride 失败时的回跳地址
        // 只保存落在 LoadNativeLibrary 范围 (libart+[0x600000,0x700000)) 的地址，
        // 防止被 SetClassLoaderOverride 内部 BLR（libart+0x896xxx）覆盖
        {
            uintptr_t ab2 = gLibartBiasCache;
            if (call_at != 0 && ab2 != 0 &&
                call_at >= ab2 + 0x600000UL && call_at < ab2 + 0x700000UL) {
                gSetClassLoaderReturn = call_at + 4;
                LOGI("refill: saved SCO-return=0x%lx (blr=0x%lx)",
                     static_cast<unsigned long>(gSetClassLoaderReturn),
                     static_cast<unsigned long>(call_at));
            }
        }

        int self_mode = 0;   // 0=未识别 1=寄存器 2=栈槽
        int self_reg = -1;
        uintptr_t self_slot = 0;
        if (call_at != 0) {
            for (int b = 4; b <= 0x60; b += 4) {
                uint32_t p = 0;
                if (!safe_read_bytes(call_at - static_cast<uintptr_t>(b), &p, sizeof(p))) break;
                int rt = 0, rn = 0, off = 0;
                // mov x0, xN  (orr x0, xzr, xN)
                if ((p & 0xFFE0FFFFu) == 0xAA0003E0u) {
                    int rm = static_cast<int>((p >> 16) & 0x1F);
                    if (rm != 31) { self_reg = rm; self_mode = 1; }
                    break;
                }
                // ldr x0, [xN, #uoff]
                if (decode_ldr_uoff(p, &rt, &rn, &off) && rt == 0) {
                    uintptr_t base = (rn == 31) ? sp : (rn == 29) ? fp
                                   : static_cast<uintptr_t>(uc->uc_mcontext.regs[rn]);
                    self_slot = base + static_cast<uintptr_t>(off);
                    self_mode = 2;
                    break;
                }
                // ldur x0, [xN, #simm]
                if (decode_ldur64(p, &rt, &rn, &off) && rt == 0) {
                    uintptr_t base = (rn == 31) ? sp : (rn == 29) ? fp
                                   : static_cast<uintptr_t>(uc->uc_mcontext.regs[rn]);
                    self_slot = static_cast<uintptr_t>(static_cast<intptr_t>(base) + off);
                    self_mode = 2;
                    break;
                }
                // ldr x0, [xN, xM]  (register offset load)
                if ((p & 0xFFE0FC00u) == 0xF8606800u) {  // ldr x0, [xN, xM, lsl #3]
                    rt = static_cast<int>(p & 0x1Fu);
                    if (rt == 0) {
                        rn = static_cast<int>((p >> 5) & 0x1Fu);
                        int rm = static_cast<int>((p >> 16) & 0x1Fu);
                        // 没法在信号处理器里安全评估，记录模式但不写
                        LOGW("refill: ldr x0,[x%d,x%d] at -0x%x not handled", rn, rm, b);
                    }
                    break;
                }
            }
        }
        if (self_mode == 1 && self_reg >= 0) {
            uc->uc_mcontext.regs[self_reg] = tls;
        } else if (self_mode == 2 && self_slot > 0x10000) {
            safe_write_bytes(self_slot, &tls, sizeof(tls));
        }
        LOGI("refill: self fix mode=%d reg=%d slot=0x%lx call=0x%lx tls=0x%lx",
             self_mode, self_reg, static_cast<unsigned long>(self_slot),
             static_cast<unsigned long>(call_at), static_cast<unsigned long>(tls));
    }
}

static bool addr_in_self(uintptr_t pc) {
    return gSelfLo != 0 && pc >= gSelfLo && pc < gSelfHi;
}

static bool resume_to_frame(ucontext_t *uc, uintptr_t slot, uintptr_t fp, uintptr_t lr,
                            bool linker, uintptr_t fault) {
    // 跳回本模块会落在包装函数中部，同时 SP 已被重算，epilogue 会 RET 到堆上。
    if (addr_in_self(lr)) {
        LOGW("main suicide resume: skip self lr=0x%lx", lr);
        return false;
    }
    uintptr_t sp = slot + 16;
    int restored = restore_callee_saved(uc, slot, fault, &sp);
    uint32_t here = 0;
    uint32_t prev = 0;
    bool jni_onload = linker || (gLibartBiasCache != 0 && lr >= gLibartBiasCache &&
                                 lr < gLibartBiasCache + 0x3000000UL);
    if (safe_read_bytes(lr, &here, sizeof(here)) && safe_read_bytes(lr - 4, &prev, sizeof(prev))) {
        bool is_call = (prev & 0xFFFFFC1Fu) == 0xD63F0000u || (prev & 0xFC000000u) == 0x94000000u;
        // LoadNativeLibrary 在 blr JNI_OnLoad 后立刻 ldr x8, [x20, #8]
        if (is_call && here == 0xF9400688u) jni_onload = true;
    }
    // LoadNativeLibrary 的序言是 sub sp,#0x140; add x29,sp,#0xe0。
    // 自毁函数自己的序言解析会把 SP 算偏，这里按调用方帧强制对齐。
    if (jni_onload && fp > 0xe0) {
        sp = fp - 0xe0;
        refill_jni_onload_regs(uc, lr, sp, fp);
    }
    if (jni_onload && !looks_like_jnienv(static_cast<uintptr_t>(uc->uc_mcontext.regs[20]))) {
        uintptr_t bases[2] = {sp, fp};
        for (uintptr_t base : bases) {
            base = untag_ptr(base);
            if (base < 0x10000) continue;
            for (uintptr_t slot = base; slot + 8 <= base + 0x600; slot += 8) {
                uint64_t cand = 0;
                if (!safe_read_bytes(slot, &cand, sizeof(cand))) break;
                if (!looks_like_jnienv(static_cast<uintptr_t>(cand))) continue;
                uc->uc_mcontext.regs[20] = untag_ptr(static_cast<uintptr_t>(cand));
                LOGI("main suicide resume: x20 recovered 0x%lx from stack",
                     static_cast<unsigned long>(uc->uc_mcontext.regs[20]));
                break;
            }
            if (looks_like_jnienv(static_cast<uintptr_t>(uc->uc_mcontext.regs[20]))) break;
        }
    }
    if (jni_onload && !looks_like_jnienv(static_cast<uintptr_t>(uc->uc_mcontext.regs[20]))) {
        LOGW("main suicide resume: x20 not JNIEnv (0x%llx), reject lr=0x%lx",
             static_cast<unsigned long long>(uc->uc_mcontext.regs[20]), lr);
        return false;
    }
    uc->uc_mcontext.pc = lr;
    uc->uc_mcontext.sp = sp;
    uc->uc_mcontext.regs[29] = fp;
    uc->uc_mcontext.regs[30] = lr;
    uc->uc_mcontext.regs[0] = jni_onload ? 0x10006 : 0;
    LOGI("main suicide resume: lr=0x%lx sp=0x%lx fp=0x%lx restored=%d x0=%s x20=0x%llx x23=0x%llx x24=0x%llx x28=0x%llx",
         lr, sp, fp, restored, jni_onload ? "jni" : "0",
         static_cast<unsigned long long>(uc->uc_mcontext.regs[20]),
         static_cast<unsigned long long>(uc->uc_mcontext.regs[23]),
         static_cast<unsigned long long>(uc->uc_mcontext.regs[24]),
         static_cast<unsigned long long>(uc->uc_mcontext.regs[28]));
    return true;
}

// tbz/tbnz、b.cond、cbz/cbnz，目标落在 BR 之后才是“检测失败就自毁”的跳过边。
static bool suicide_skip_target(uint32_t ins, uintptr_t pc, uintptr_t br, uintptr_t *target) {
    auto in_range = [&](uintptr_t t) { return t > br && t < br + 0x1000; };
    if ((ins & 0xFFF8001Fu) == 0x36000000u || (ins & 0xFFF8001Fu) == 0x37000000u) {
        int imm = static_cast<int>((ins >> 5) & 0x3FFFu);
        if (imm & 0x2000) imm -= 0x4000;
        uintptr_t t = pc + static_cast<intptr_t>(imm) * 4;
        if (in_range(t)) { *target = t; return true; }
    }
    if ((ins & 0xFF000010u) == 0x54000000u) {
        int imm = static_cast<int>((ins >> 5) & 0x7FFFFu);
        if (imm & 0x40000) imm -= 0x80000;
        uintptr_t t = pc + static_cast<intptr_t>(imm) * 4;
        if (in_range(t)) { *target = t; return true; }
    }
    uint32_t top = ins & 0x7F000000u;
    if (top == 0x34000000u || top == 0x35000000u) {
        int imm = static_cast<int>((ins >> 5) & 0x7FFFFu);
        if (imm & 0x40000) imm -= 0x80000;
        uintptr_t t = pc + static_cast<intptr_t>(imm) * 4;
        if (in_range(t)) { *target = t; return true; }
    }
    return false;
}

// 自毁把 SP/LR 清零，但 x29 还是 JNI_OnLoad 的帧。回到检测分支的另一侧，
// 让解包继续，而不是假装 JNI_OnLoad 已经返回。
static bool try_continue_past_inline_suicide(ucontext_t *uc, uintptr_t fault) {
    uintptr_t fp = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[29]));
    if (fp < 0x10000 || (fp & 0xF) != 0) return false;
    uint64_t saved_lr = 0;
    if (!safe_read_bytes(fp + 8, &saved_lr, sizeof(saved_lr))) return false;
    if (untag_ptr(static_cast<uintptr_t>(saved_lr)) < 0x10000) return false;

    ExecMap maps[128];
    int nmaps = load_exec_maps(maps, 128);
    uintptr_t gadget = 0;
    int br_at = -1;
    for (int mi = 0; mi < nmaps && gadget == 0; ++mi) {
        if ((maps[mi].kind & 4) == 0) continue;
        uintptr_t lo = maps[mi].lo;
        uintptr_t hi = maps[mi].hi;
        uint32_t buf[1024];
        for (uintptr_t p = lo; p + 32 < hi && gadget == 0; ) {
            size_t nbyte = 4096;
            if (p + nbyte > hi) nbyte = static_cast<size_t>(hi - p);
            nbyte &= ~static_cast<size_t>(3);
            if (nbyte < 32 || !safe_read_bytes(p, buf, nbyte)) {
                p += 4096;
                continue;
            }
            size_t nw = nbyte / 4;
            for (size_t k = 0; k + 3 < nw; ++k) {
                // 匹配自毁序列：movz x0, #N; add sp, sp, #0; mov x30, x0
                // N 的低 16 位必须等于 fault 地址的低 16 位。
                // 兼容两类 DexHelper：
                //   fault=0      → movz x0, #0     (0xD2800000)  ICBC/BOC/ABC/CCB
                //   fault=0x088c → movz x0, #0x088c (0xD2811180) 广发银行
                // ARM64 编码：movz x0, #imm16 = (D2800000 | (imm16<<5))，hw=0，Rd=x0
                if ((buf[k] & 0xFF80001Fu) != 0xD2800000u               // movz x0 (hw=0, Rd=x0)
                    || ((buf[k] >> 5) & 0xFFFFu) != (fault & 0xFFFFu)   // imm16 == fault[15:0]
                    || buf[k + 1] != 0x9100001Fu                          // add sp, sp, #0
                    || buf[k + 2] != 0xAA0003FEu) {                       // mov x30, x0
                    continue;
                }
                bool hit = true;  // buf[k] 本身携带 fault 地址，无需向前扫描
                int maxk = 8;
                if (k + static_cast<size_t>(maxk) > nw) maxk = static_cast<int>(nw - k);
                for (int n = 3; n < maxk; ++n) {
                    if ((buf[k + n] & 0xFFFFFC1Fu) == 0xD61F0000u) {
                        gadget = p + k * 4;
                        br_at = n;
                        break;
                    }
                }
                if (gadget != 0) break;
            }
            p += (nbyte > 32) ? nbyte - 32 : nbyte;
        }
    }
    if (gadget == 0 || br_at < 0) return false;
    uintptr_t br = gadget + static_cast<uintptr_t>(br_at) * 4;

    uintptr_t cont = 0;
    for (int back = 1; back <= 16 && cont == 0; ++back) {
        uint32_t ins = 0;
        uintptr_t at = gadget - static_cast<uintptr_t>(back) * 4;
        if (!safe_read_bytes(at, &ins, sizeof(ins))) break;
        suicide_skip_target(ins, at, br, &cont);
    }
    // 若前向 16 条指令内无条件跳转，自毁位于无条件执行路径（已明确检测到 hook）。
    // 使用 br 后第一条指令作为 cont，让函数走完正常 epilogue 返回调用方。
    // epilogue 会从自己的 stack frame 恢复 callee-saved 寄存器（恢复 LoadNativeLibrary 存入的值），
    // 解决 Thread::Current()=null 的问题。
    // 同时设置 x0=0（模拟"未检测到 hook"返回值），以便上层正常继续。
    bool cont_from_fallback = false;
    if (cont == 0) {
        uint32_t after_br = 0;
        if (!safe_read_bytes(br + 4, &after_br, sizeof(after_br))) return false;
        cont = br + 4;
        cont_from_fallback = true;
        LOGI("suicide_skip: no cond branch found, fallback cont=br+4=0x%lx", cont);
    }

    int fp_off = -1;
    uintptr_t add_at = 0;
    for (int back = 0; back < 0x1000 && fp_off < 0; ++back) {
        uint32_t ins = 0;
        uintptr_t at = gadget - static_cast<uintptr_t>(back) * 4;
        if (!safe_read_bytes(at, &ins, sizeof(ins))) break;
        if ((ins & 0xFF8003FFu) == 0x910003FDu) {
            uint32_t imm = (ins >> 10) & 0xFFF;
            if ((ins >> 22) & 1u) imm <<= 12;
            fp_off = static_cast<int>(imm);
            add_at = at;
        }
    }
    if (fp_off < 0 || fp <= static_cast<uintptr_t>(fp_off)) return false;
    int extra = 0;
    for (int n = 1; n <= 4; ++n) {
        uint32_t ins = 0;
        if (!safe_read_bytes(add_at + static_cast<uintptr_t>(n) * 4, &ins, sizeof(ins))) break;
        if ((ins & 0xFF8003FFu) != 0xD10003FFu) continue;
        uint32_t imm = (ins >> 10) & 0xFFF;
        if ((ins >> 22) & 1u) imm <<= 12;
        extra = static_cast<int>(imm);
        break;
    }
    uintptr_t sp = fp - static_cast<uintptr_t>(fp_off + extra);
    uint64_t probe = 0;
    if ((sp & 0xF) != 0 || !safe_read_bytes(sp, &probe, sizeof(probe))) return false;
    uint32_t cont_ins = 0;
    if (!safe_read_bytes(cont, &cont_ins, sizeof(cont_ins))) return false;

    uc->uc_mcontext.pc = cont;
    uc->uc_mcontext.sp = sp;

    // DexHelper 检测代码（内联在外层函数中）可能把 x23 用作临时寄存器，
    // 而外层函数（如 libDexHelper.so:0x31a38）在序言里把 tpidr_el0 存入 x23
    // 作为 stack-protector 的 canary 基址：
    //   prologue:  mrs x23, tpidr_el0; ldr xN, [x23, #0x28]; str xN, [sp, #M]
    //   epilogue:  ldr xN, [sp, #M]; ldr xM, [x23, #0x28]; cmp xN, xM; bne __stack_chk_fail
    // 检测代码破坏 x23 后，我们继续执行到 cont，x23 已是脏值（实测为 0）。
    // 恢复 x23 = tpidr_el0，使 epilogue 能正确读取 canary，避免 SIGABRT。
    // 参见 tombstone: x23=0, abort message='stack corruption detected (-fstack-protector)'
    {
        uintptr_t tls = 0;
        asm volatile("mrs %0, tpidr_el0" : "=r"(tls));
        if (tls > 0x10000) {
            uc->uc_mcontext.regs[23] = tls;
        }
    }

    // fallback（无条件路径）：br x0 自毁后 x0 = fault_addr（0x088c 等），
    // 而 epilogue 结束时 x0 应为 0（"未检测到 hook"）。
    // 防止上层函数误判返回值，导致再次触发自毁或 ART 路径出错。
    if (cont_from_fallback) {
        uc->uc_mcontext.regs[0] = 0;
    }

    LOGI("suicide continue: gadget=0x%lx pc=0x%lx sp=0x%lx fp=0x%lx x23=0x%lx fallback=%d",
         gadget, cont, sp, fp,
         static_cast<unsigned long>(uc->uc_mcontext.regs[23]),
         cont_from_fallback ? 1 : 0);
    return true;
}

static bool try_resume_main_after_suicide(ucontext_t *uc, uintptr_t fault) {
    ExecMap maps[64];
    int nmaps = load_exec_maps(maps, 64);
    uintptr_t live_fp = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[29]));

    struct Cand {
        uintptr_t slot;
        uintptr_t fp;
        uintptr_t lr;
        bool linker;
    };
    Cand cands[8];
    int nc = 0;
    auto push = [&](uintptr_t slot, uintptr_t raw_fp, uintptr_t raw_lr) {
        if (nc >= 8) return;
        uintptr_t lr = 0;
        bool linker = false;
        if (!classify_return(raw_lr, maps, nmaps, &lr, &linker)) return;
        for (int i = 0; i < nc; ++i) {
            if (cands[i].lr == lr && cands[i].slot == slot) return;
        }
        cands[nc++] = Cand{slot, untag_ptr(raw_fp), lr, linker};
    };

    if ((live_fp & 0xF) == 0 && live_fp > 0x10000) {
        uintptr_t fp = live_fp;
        for (int depth = 0; depth < 8 && nc < 8; ++depth) {
            uint64_t pair[2]{};
            if (!safe_read_bytes(fp, pair, sizeof(pair))) break;
            push(fp, static_cast<uintptr_t>(pair[0]), static_cast<uintptr_t>(pair[1]));
            uintptr_t prev = untag_ptr(static_cast<uintptr_t>(pair[0]));
            if ((prev & 0xF) != 0 || prev <= fp || prev > fp + 0x100000ULL) break;
            fp = prev;
        }
    }

    if (nc == 0 && (live_fp & 0xF) == 0 && live_fp > 0x10000) {
        uintptr_t end = live_fp + 0x800;
        for (uintptr_t slot = live_fp; slot + 16 <= end && nc < 8; slot += 8) {
            uint64_t pair[2]{};
            if (!safe_read_bytes(slot, pair, sizeof(pair))) break;
            uintptr_t prev = untag_ptr(static_cast<uintptr_t>(pair[0]));
            if ((prev & 0xF) != 0 || prev <= slot) continue;
            push(slot, prev, static_cast<uintptr_t>(pair[1]));
        }
    }

    if (nc == 0) {
        uint64_t pair[2]{};
        if (live_fp > 0x10000) safe_read_bytes(live_fp, pair, sizeof(pair));
        LOGW("main suicide no frame: fp=0x%lx [fp]=0x%llx [fp+8]=0x%llx maps=%d",
             live_fp,
             static_cast<unsigned long long>(pair[0]),
             static_cast<unsigned long long>(pair[1]),
             nmaps);
        return false;
    }

    for (int i = 0; i < nc; ++i) {
        if (addr_in_self(cands[i].lr)) continue;
        int kind = exec_kind_at(maps, nmaps, cands[i].lr);
        if ((kind & 4) != 0) continue;
        if (resume_to_frame(uc, cands[i].slot, cands[i].fp, cands[i].lr,
                            cands[i].linker, fault)) {
            return true;
        }
    }
    return false;
}

static thread_local int gMainSuicideTries = 0;

static bool addr_in_libart(uintptr_t pc) {
    uintptr_t ab = gLibartBiasCache;
    return ab != 0 && pc >= ab && pc < ab + 0x3000000UL;
}

// 自毁后若直接 pc=LR 且 x0=0，LoadNativeLibrary 会走进
// "Bad JNI version returned from JNI_OnLoad ... : 0"。
// 此时 x19–x28 已被壳打脏，path / error_msg 是野指针，
// StringAppendV 的 memcpy 会再 SIGSEGV，工商启动即闪退。
// 只有确认 LR 就在 blr JNI_OnLoad 后面时，才按 ABI 填回寄存器并返回 JNI_VERSION_1_6。
static bool try_return_from_jni_onload(ucontext_t *uc) {
    uintptr_t lr = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
    if (lr < 0x10000UL || (lr & 3) != 0) return false;

    uintptr_t site = 0;
    for (int delta = 0; delta <= 8; ++delta) {
        uintptr_t at = lr - static_cast<uintptr_t>(delta) * 4;
        uint32_t here = 0;
        uint32_t prev = 0;
        if (!safe_read_bytes(at, &here, sizeof(here))) break;
        if (!safe_read_bytes(at - 4, &prev, sizeof(prev))) break;
        bool is_call = (prev & 0xFFFFFC1Fu) == 0xD63F0000u || (prev & 0xFC000000u) == 0x94000000u;
        if (is_call && here == 0xF9400688u) {
            site = at;
            break;
        }
    }
    if (site == 0) return false;

    uintptr_t fp = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[29]));
    uintptr_t sp = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.sp));
    if (fp > 0xe0 && (fp & 0xF) == 0) {
        sp = fp - 0xe0;
        uc->uc_mcontext.regs[29] = fp;
    }
    refill_jni_onload_regs(uc, site, sp, fp);
    uc->uc_mcontext.pc = site;
    uc->uc_mcontext.sp = sp;
    uc->uc_mcontext.regs[30] = site;
    uc->uc_mcontext.regs[0] = 0x10006;
    LOGI("jni_onload abi return: lr=0x%lx sp=0x%lx fp=0x%lx x20=0x%llx x24=0x%llx",
         site, sp, fp,
         static_cast<unsigned long long>(uc->uc_mcontext.regs[20]),
         static_cast<unsigned long long>(uc->uc_mcontext.regs[24]));
    return true;
}

// ldp x29, x30, [sp, #imm]
static bool decode_ldp_fp_lr(uint32_t ins, int *off) {
    if ((ins & 31u) != 29u) return false;
    if (((ins >> 10) & 31u) != 30u) return false;
    if (((ins >> 5) & 31u) != 31u) return false;
    if ((ins & 0xFFC00000u) != 0xA9400000u) return false;
    int imm7 = static_cast<int>((ins >> 15) & 0x7Fu);
    if (imm7 & 0x40) imm7 -= 0x80;
    *off = imm7 * 8;
    return true;
}

// add sp, sp, #imm
static bool decode_add_sp(uint32_t ins, int *imm) {
    if ((ins & 0xFFC003FFu) != 0x910003FFu) return false;
    int v = static_cast<int>((ins >> 10) & 0xFFFu);
    if ((ins >> 22) & 1u) v <<= 12;
    *imm = v;
    return true;
}

// 自毁把 x24 留成 0x10004 一类的小整数后，LoadNativeLibrary 会 ldr [x24,#8]。
// 通用 pc+4 会把旁边的 x0（JNI_VERSION_1_6）一起清掉，接着在空指针退出。
// 帧还在：直接走到本函数的 epilogue，让 System.loadLibrary 得到成功。
static bool try_complete_load_native_library(ucontext_t *uc) {
    uintptr_t pc = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.pc));
    if (!addr_in_libart(pc) || (pc & 3u) != 0) return false;
    uintptr_t fp = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[29]));
    uintptr_t sp = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.sp));
    if (fp < 0x10000 || sp < 0x10000 || fp <= sp || fp - sp > 0x400) return false;
    int frame = static_cast<int>(fp - sp);
    for (int i = 0; i < 0x400; ++i) {
        uint32_t a = 0, b = 0, c = 0;
        uintptr_t at = pc + static_cast<uintptr_t>(i) * 4;
        if (!safe_read_bytes(at, &a, sizeof(a))) return false;
        if (!safe_read_bytes(at + 4, &b, sizeof(b))) return false;
        if (!safe_read_bytes(at + 8, &c, sizeof(c))) return false;
        int off = 0, imm = 0;
        if (!decode_ldp_fp_lr(a, &off) || off != frame) continue;
        if (!decode_add_sp(b, &imm) || imm < off || imm > 0x800) continue;
        if (c != 0xD65F03C0u) continue;
        uc->uc_mcontext.pc = at;
        uc->uc_mcontext.regs[0] = 1;
        LOGI("LoadNativeLibrary epilogue: pc=0x%lx frame=0x%x add=0x%x", at, frame, imm);
        return true;
    }
    return false;
}

// 建行壳把 JNI_OnLoad 的返回地址留在帧里，再 BR 到未对齐地址触发 SIGBUS。
// 帧上的 lr 是调用点的下一条，跳回去等于没走自毁。
static bool try_skip_unaligned_branch(ucontext_t *uc) {
    uintptr_t fp = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[29]));
    if (fp < 0x10000 || (fp & 0xF) != 0) return false;
    uint64_t saved = 0;
    if (!safe_read_bytes(fp + 8, &saved, sizeof(saved))) return false;
    uintptr_t cont = untag_ptr(static_cast<uintptr_t>(saved));
    uintptr_t pc = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.pc));
    if (cont < 0x10000 || (cont & 3u) != 0 || cont == pc) return false;
    uint32_t ins = 0;
    if (!safe_read_bytes(cont, &ins, sizeof(ins))) return false;
    uc->uc_mcontext.pc = cont;
    uc->uc_mcontext.regs[30] = cont;
    LOGI("unaligned branch skip: pc=0x%lx -> 0x%lx ins=0x%x", pc, cont, ins);
    return true;
}

static void dexhelper_sigsegv_handler(int sig, siginfo_t *info, void *uctx) {
    uintptr_t fault_addr = reinterpret_cast<uintptr_t>(info->si_addr);
    ucontext_t *uc = reinterpret_cast<ucontext_t *>(uctx);
    uintptr_t pc = static_cast<uintptr_t>(uc->uc_mcontext.pc);
    pid_t tid = static_cast<pid_t>(syscall(SYS_gettid));
    bool is_main = (gMainTid != 0 && tid == gMainTid);

    // ─── 进程过滤：Zygote 继承的 handler 只在目标包进程中生效 ───────────────
    // gProcessIsTarget == -1 意味着 handler 是从 Zygote 继承的，本进程尚未检查。
    // 此时在 signal handler 里安全读取 cmdline 并缓存结果。
    // 非目标进程直接转发给原始 handler，确保系统进程崩溃报告不受干扰。
    {
        int pt = gProcessIsTarget.load(std::memory_order_acquire);
        if (pt < 0) {
            check_and_cache_process_target();
            pt = gProcessIsTarget.load(std::memory_order_acquire);
            // check_and_cache_process_target() 可能更新了 gMainTid（Zygote fork 修正），重新计算
            is_main = (gMainTid != 0 && tid == gMainTid);
        }
        if (pt == 0) {
            forward_to_original(sig, info, uctx);
            return;
        }
    }

    // ─── SIGILL：通常是 SetClassLoaderOverride 里 AUTIASP 因 PAC 验证失败引起 ───
    // DexHelper 自毁后恢复执行时，SetClassLoaderOverride 保存在栈上的 LR 被清零，
    // 导致 AUTIASP 验证失败（ILL_ILLOPN）。此时跳回 LoadNativeLibrary 侧保存的地址即可。
    if (sig == SIGILL) {
        uintptr_t ab_ill = gLibartBiasCache;
        if (is_main && ab_ill != 0 && gMainSuicideTries > 0 && gSetClassLoaderReturn != 0) {
            // SetClassLoaderOverride 范围：liart+[0x896340, 0x8963A0)
            bool in_sco = (pc >= ab_ill + 0x896340UL && pc < ab_ill + 0x8963A0UL);
            if (in_sco) {
                uintptr_t ret = gSetClassLoaderReturn;
                uintptr_t poff_sco = pc - ab_ill;

                // AUTIASP (+84) 时 LDP X29,X30,[SP],#32 已运行（SCO+80），SP 已恢复；
                // 比 +84 早时 LDP 还未运行，SCO 帧还在，需要加 32。
                if (poff_sco < 0x896394UL - 0x896340UL) {
                    uc->uc_mcontext.sp = uc->uc_mcontext.sp + 32;
                }
                // 此时 uc->sp == LNL 局部 SP（SUB SP,SP,#0x130 之后）
                uintptr_t lnl_sp = static_cast<uintptr_t>(uc->uc_mcontext.sp);

                // ── 恢复 LNL 被 DexHelper 清零的帧寄存器 ──────────────────────
                // LNL+32: ADD X29, SP, #0xD0  → fp = SP + 0xD0
                uc->uc_mcontext.regs[29] = lnl_sp + 0xD0UL;

                // LNL+36: MRS X22, TPIDR_EL0  → x22 = 线程 TLS 指针
                uintptr_t tls_ill = 0;
                asm volatile("mrs %0, tpidr_el0" : "=r"(tls_ill));
                if (tls_ill) {
                    uc->uc_mcontext.regs[22] = tls_ill;

                    // LNL+68: STUR X8,[X29,#-16]  → canary 存在 [SP+0xC0]
                    // 验证失败原因：DexHelper 清零了该槽位 → SIGABRT (stack_chk_fail)
                    uintptr_t canary_slot = lnl_sp + 0xC0UL;
                    uint64_t canary_val = 0;
                    if (safe_read_bytes(tls_ill + 0x28, &canary_val, 8) && canary_val) {
                        *reinterpret_cast<volatile uint64_t *>(canary_slot) = canary_val;
                        LOGI("SecNeo SIGILL: restored x29=0x%lx x22=0x%lx canary=0x%lx at [sp+0xC0]=0x%lx",
                             lnl_sp + 0xD0UL, tls_ill, canary_val, canary_slot);
                    }
                }

                LOGI("SecNeo SIGILL in SCO: jump to ret=0x%lx (pc_off=0x%lx)",
                     ret, poff_sco);
                uc->uc_mcontext.pc = ret;
                return;
            }
        }
        forward_to_original(sig, info, uctx);
        return;
    }

    // 建行：JNI_OnLoad 检测到完整 bypass 后 BR 到未对齐地址，信号是 SIGBUS 不是 SIGSEGV。
    if (sig == SIGBUS && info->si_code == BUS_ADRALN &&
        fault_addr == pc && fault_addr > 0x10000U && (pc & 3u) != 0) {
        bool leader = tid == static_cast<pid_t>(syscall(SYS_getpid));
        if (!is_main && !leader) {
            LOGI("unaligned SIGBUS non-main: fault=0x%lx tid=%d -> exit", fault_addr, tid);
            syscall(SYS_exit, 0);
            __builtin_unreachable();
        }
        LOGI("unaligned SIGBUS main: fault=0x%lx fp=0x%lx",
             fault_addr, static_cast<uintptr_t>(uc->uc_mcontext.regs[29]));
        if (gMainSuicideTries < 4 && try_skip_unaligned_branch(uc)) {
            ++gMainSuicideTries;
            return;
        }
        if (gMainSuicideTries < 8 && try_return_from_jni_onload(uc)) {
            ++gMainSuicideTries;
            return;
        }
        if (gMainSuicideTries < 32 && try_resume_main_after_suicide(uc, fault_addr)) {
            ++gMainSuicideTries;
            return;
        }
        forward_to_original(sig, info, uctx);
        return;
    }

    // ─── 情形0: JNI_OnLoad 跳到垃圾地址（SecNeo 自毁变体） ───
    // 特征: pc == fault_addr, SEGV_MAPERR, 地址 > 0x10000 且不在 libart
    // ICBC 使用 SecNeo (com.secneo.apkwrapper.AW)。其 JNI_OnLoad 检测到 Xposed 注入后，
    // 计算一个地址（如 0xb6a212dc）并直接 BR 到该未映射地址。
    if (info->si_code == SEGV_MAPERR && fault_addr == pc && fault_addr > 0x10000U) {
        bool in_art = false;
        {
            uintptr_t ab = gLibartBiasCache;
            if (ab != 0 && pc >= ab && pc < ab + 0x3000000UL) in_art = true;
        }
        if (!in_art) {
            if (!is_main) {
                LOGI("SecNeo garbage-jump (non-main): fault=0x%lx pc=0x%lx tid=%d -> exit",
                     fault_addr, pc, tid);
                syscall(SYS_exit, 0);
                __builtin_unreachable();
            }
            // 主线程：先按 LoadNativeLibrary 的帧把被调用者寄存器填回去，
            // 再返回 JNI_VERSION_1_6。只改 pc/x0 会让后续拼错误串时 memcpy 崩掉。
            LOGI("SecNeo garbage-jump (main): fault=0x%lx lr=0x%lx",
                 fault_addr, static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
            if (try_return_from_jni_onload(uc)) {
                ++gMainSuicideTries;
                return;
            }
            if (gMainSuicideTries < 32 && try_resume_main_after_suicide(uc, fault_addr)) {
                ++gMainSuicideTries;
                return;
            }
            LOGI("SecNeo garbage-jump: no valid LR, parking main thread");
            uc->uc_mcontext.pc = reinterpret_cast<uintptr_t>(&youzeng_main_suicide_park);
            uc->uc_mcontext.sp = reinterpret_cast<uintptr_t>(gParkStack + sizeof(gParkStack) - 16);
            uc->uc_mcontext.regs[29] = 0;
            uc->uc_mcontext.regs[30] = reinterpret_cast<uintptr_t>(&youzeng_main_suicide_park);
            return;
        }
    }

    // ─── 情形1: 极小地址崩溃 (DexHelper 自毁: 0x27 / 0x88c / 0x13dc / 0x79c) ───
    // 特征：PC 和 fault 都落在 <0x10000（主动跳到无效地址），不是 ART NPE。
    // 工商会在主线程触发；其它行多在 timer 线程。
    if (fault_addr < 0x10000U) {
        bool dex_suicide = (pc < 0x10000U);
        if (!is_main) {
            LOGI("DexHelper suicide intercepted (MAPERR): fault=0x%lx pc=0x%lx tid=%d -> thread exit",
                 fault_addr, pc, tid);
            syscall(SYS_exit, 0);
            __builtin_unreachable();
        }
        if (dex_suicide) {
            // 子进程（push/tools）主线程自毁：不尝试 ART 恢复（会引起 ART corruption），
            // 直接整体退出子进程。AMS 会自动重启；主进程不受影响。
            if (gIsSubProcess) {
                LOGI("DexHelper main-thread suicide (sub-process): exit_group, fault=0x%lx tid=%d",
                     fault_addr, tid);
                syscall(SYS_exit_group, 0);
                __builtin_unreachable();
            }
            // 主线程自毁会把 SP/LR 清零。不改 DexHelper 代码（改了会被 syscall SIGKILL）。
            // 先回到检测分支的另一侧，让 JNI_OnLoad 把真正的 Application 解出来。
            if (try_continue_past_inline_suicide(uc, fault_addr)) {
                gDexLoading.store(false, std::memory_order_release);
                return;
            }
            if (try_return_from_jni_onload(uc)) {
                ++gMainSuicideTries;
                return;
            }
            if (gMainSuicideTries < 32 && try_resume_main_after_suicide(uc, fault_addr)) {
                ++gMainSuicideTries;
                return;
            }
            uintptr_t lr = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
            // 回到 ART 时不能交 0：那就是这次 tombstone 里的 Bad JNI version。
            if (lr > 0x10000UL && !addr_in_libart(lr)) {
                uc->uc_mcontext.pc = lr;
                uc->uc_mcontext.regs[0] = 0;
                LOGI("DexHelper main-thread suicide: fault=0x%lx -> return to LR=0x%lx",
                     fault_addr, lr);
                return;
            }
            LOGW("DexHelper main-thread suicide: fault=0x%lx fp=0x%lx no frame -> park",
                 fault_addr, static_cast<uintptr_t>(uc->uc_mcontext.regs[29]));
            uc->uc_mcontext.pc = reinterpret_cast<uintptr_t>(&youzeng_main_suicide_park);
            uc->uc_mcontext.sp = reinterpret_cast<uintptr_t>(gParkStack + sizeof(gParkStack) - 16);
            uc->uc_mcontext.regs[29] = 0;
            uc->uc_mcontext.regs[30] = reinterpret_cast<uintptr_t>(&youzeng_main_suicide_park);
            return;
        }
        // 刚从自毁跳回 ART，x20 仍是脏值时，ldr x8, [x20, #8] 会落到小地址。
        // 在当前栈帧里找一个能当 JNIEnv 的指针，填回 x20 再执行这条指令。
        if (is_main && gMainSuicideTries > 0 && gMainSuicideTries < 8) {
            uint32_t ins = 0;
            if (safe_read_bytes(pc, &ins, sizeof(ins)) && ins == 0xF9400688u) {
                uintptr_t bases[2] = {
                    static_cast<uintptr_t>(uc->uc_mcontext.sp),
                    untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[29])),
                };
                for (uintptr_t base : bases) {
                    base = untag_ptr(base);
                    if (base < 0x10000) continue;
                    for (uintptr_t slot = base; slot + 8 <= base + 0x500; slot += 8) {
                        uint64_t cand = 0;
                        if (!safe_read_bytes(slot, &cand, sizeof(cand))) break;
                        uintptr_t env = untag_ptr(static_cast<uintptr_t>(cand));
                        if (env < 0x10000 || (env & 7) != 0) continue;
                        uint64_t fns = 0;
                        if (!safe_read_bytes(env, &fns, sizeof(fns))) continue;
                        uintptr_t art = gLibartBiasCache;
                        uintptr_t fnp = untag_ptr(static_cast<uintptr_t>(fns));
                        if (art == 0 || fnp < art || fnp >= art + 0x3000000UL) continue;
                        uint64_t mid = 0;
                        if (!safe_read_bytes(env + 8, &mid, sizeof(mid))) continue;
                        uintptr_t thread = untag_ptr(static_cast<uintptr_t>(mid));
                        if (thread < 0x10000) continue;
                        uint32_t word = 0;
                        if (!safe_read_bytes(thread + 0x4d0, &word, sizeof(word))) continue;
                        uc->uc_mcontext.regs[20] = env;
                        LOGI("art JNIEnv retry: x20=0x%lx fault=0x%lx", env, fault_addr);
                        return;
                    }
                }
            }
        }
        {
            uintptr_t ab = gLibartBiasCache;
            bool pc_in_art = (ab != 0 && pc >= ab && pc < ab + 0x3000000UL);
            uintptr_t poff = pc_in_art ? (pc - ab) : 0xFFFFFFFFUL;
            LOGI("small-addr fault in main thread (non-suicide): fault=0x%lx pc=0x%lx pc_off=0x%lx in_art=%d",
                 fault_addr, pc, poff, (int)pc_in_art);
            if (is_main && pc_in_art && gMainSuicideTries > 0 && try_complete_load_native_library(uc)) {
                return;
            }
            // ── 二次崩溃修复：Thread* null 导致 ART 函数（如 SetClassLoaderOverride）崩溃 ──
            // 场景：DexHelper JNI_OnLoad 检测路径清零了 callee-saved 寄存器（x25 等），
            //       第一次 SIGSEGV/SIGBUS 被恢复后，LoadNativeLibrary 继续执行，
            //       但 Thread* 所在的寄存器/栈槽未被完整修复，调用 SetClassLoaderOverride
            //       时 x0（this=Thread*）为 null。
            // 策略①：直接跳到 LR（SetClassLoaderOverride 的调用点后一条指令），
            //         跳过该调用；LoadNativeLibrary 仍能正常返回 true。
            // 策略②（兜底）：用 tpidr_el0 修复 x0=Thread*，让函数继续执行。
            if (is_main && pc_in_art && gMainSuicideTries > 0) {
                uintptr_t lr = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
                // LR 应指向 LoadNativeLibrary 内部（也在 libart 范围内），
                // 但不能落在 SetClassLoaderOverride 自身内（会死循环）。
                uintptr_t ab2 = gLibartBiasCache;
                bool lr_in_sco = (ab2 != 0 && lr >= ab2 + 0x896340UL && lr < ab2 + 0x8963A0UL);
                if (lr > 0x10000 && addr_in_libart(lr) && !lr_in_sco) {
                    LOGI("SecNeo second-crash: null-this in ART fn, skip to LR=0x%lx (pc_off=0x%lx)",
                         lr, poff);
                    uc->uc_mcontext.pc = lr;
                    return;
                }
                // LR 不在 libart 或落在 SCO 内（PAC 签名后无法直接跳），
                // 用 tpidr_el0 修复 x0=Thread*，让函数继续；
                // 若后续 AUTIASP 失败由 SIGILL 处理器跳到 gSetClassLoaderReturn。
                uintptr_t tls = 0;
                asm volatile("mrs %0, tpidr_el0" : "=r"(tls));
                if (tls > 0x10000 && uc->uc_mcontext.regs[0] == 0) {
                    LOGI("SecNeo second-crash: x0=0→tls=0x%lx (pc_off=0x%lx)", tls, poff);
                    uc->uc_mcontext.regs[0] = tls;
                    return;
                }
            }
            // SecNeo null-deref: PC 在合法代码（如 vdex H.load）中，fault 是小地址/NULL
            // 不是 ART 内部崩溃 → 像 DexHelper 自毁一样尝试 LR 恢复
            if (!pc_in_art) {
                uintptr_t lr = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
                LOGI("SecNeo null-deref: fault=0x%lx pc=0x%lx lr=0x%lx -> try recovery", fault_addr, pc, lr);
                if (try_return_from_jni_onload(uc)) {
                    ++gMainSuicideTries;
                    return;
                }
                if (gMainSuicideTries < 32 && try_resume_main_after_suicide(uc, fault_addr)) {
                    ++gMainSuicideTries;
                    return;
                }
                if (lr > 0x10000UL && !addr_in_libart(lr)) {
                    uc->uc_mcontext.pc = lr;
                    uc->uc_mcontext.regs[0] = 0;
                    return;
                }
                LOGI("SecNeo null-deref: no LR, parking main thread");
                uc->uc_mcontext.pc = reinterpret_cast<uintptr_t>(&youzeng_main_suicide_park);
                uc->uc_mcontext.sp = reinterpret_cast<uintptr_t>(gParkStack + sizeof(gParkStack) - 16);
                uc->uc_mcontext.regs[29] = 0;
                uc->uc_mcontext.regs[30] = reinterpret_cast<uintptr_t>(&youzeng_main_suicide_park);
                return;
            }
        }
        forward_to_original(sig, info, uctx);
        return;
    }

    // ─── 情形2: DexHelper 相关 ACCERR ───
    // 1) DexHelper exec 段内自毁 shellcode（PC 落在 DexHelper）
    // 2) race-patcher / GOT 补丁线程写未解密页（fault 落在 DexHelper，PC 在我们 so）
    // 非主线程一律吞掉，避免整进程被拖死。
    if (info->si_code == SEGV_ACCERR) {
        uintptr_t dh_bias = gDexHelperBiasCache;
        if (dh_bias == 0) dh_bias = so_bias(kDexHelperSo);
        bool pc_in_dh = (dh_bias != 0 && pc >= dh_bias && pc < dh_bias + 0x200000UL);
        bool fault_in_dh = (dh_bias != 0 && fault_addr >= dh_bias && fault_addr < dh_bias + 0x200000UL);
        if ((pc_in_dh || fault_in_dh) && !is_main) {
            LOGI("DexHelper ACCERR intercepted: pc=0x%lx fault=0x%lx pc_in=%d fault_in=%d -> thread exit",
                 pc, fault_addr, (int)pc_in_dh, (int)fault_in_dh);
            syscall(SYS_exit, 0);
            __builtin_unreachable();
        }
    }

    // ─── 情形3: ART ClassLinker 读/写 DexHelper 写入的损坏指针 ───
    // 特征: fault_addr > 0x10000, PC 在 libart.so 范围内
    // 同时处理 SEGV_MAPERR（读取未映射地址）和 SEGV_ACCERR（写入只读/只执行地址）
    //
    // 注意: 不在此处限制 gArtSkipCount，精准重定向可处理任意数量的损坏方法。
    if (fault_addr > 0x10000U) {
        uintptr_t art_base = gLibartBiasCache;
        if (art_base != 0 && pc >= art_base && pc < art_base + 0x3000000UL) {
            uintptr_t pc_off = pc - art_base;  // offset inside libart.so

            // 工商：JNI_OnLoad 自毁恢复后 x24=0x10004，ldr [x24,#8] 落到 0x1000c。
            // 不能 pc+4 并清掉数值接近的 x0，否则 LoadNativeLibrary 会在空指针退出。
            if (is_main && gMainSuicideTries > 0 && try_complete_load_native_library(uc)) {
                return;
            }

            // ─── 精准重定向：ClassLinker::LoadMethod 中的损坏 OAT 访问 ───
            //
            // 分析（BuildId: d12e7186a25c1ddd3163f9bf5ae7c82b, arm64, Android 13）：
            //
            // ── LoadMethod 中的 OAT 类型索引访问 ──
            //   0x2a8da4: ldr w8, [x10, x8, lsl #2] ← CRASH #1 (MAPERR/ACCERR)
            //     垃圾类型索引越界，修复: x8=0, x26=kFakeShorty; 跳到 2a8de0
            //   0x2a8db4: ldrsb w11, [x26], #0x1    ← CRASH #2 (ACCERR)
            //     x26=损坏的 shorty 指针，修复: x26=kFakeShorty; 跳到 2a8de0
            //   0x2a8e04: ldr w9, [x10, x9, lsl #2] ← CRASH #4 (MAPERR/ACCERR)
            //     第二组类型索引越界（返回类型），修复: x10=0, x25=kFakeShorty; 跳到 2a8e40
            //   0x2a8e14: ldrsb w11, [x25], #0x1    ← CRASH #3 (ACCERR/MAPERR)
            //     x25=损坏的返回类型指针，修复: x10=0, x25=kFakeShorty; 跳到 2a8e40
            //
            // ── ClassAccessor::ClassAccessor 中的 class_data_item 读取 ──
            //   0x27d3dc: ldrsb w8, [x9], #0x1       ← CRASH #5 (ACCERR)
            //     x9=损坏的 class_data_item 指针，修复: 跳到 null 路径 0x27d438
            //
            //   关键: x26/x25 必须是有效指针（后续代码在 2a8e88/2a8fa0 解引用它们）。
            //         用假 shorty "V" 代替 xzr=0，避免 NULL 解引用崩溃。
            //
            //   "no-code" 路径   (0x2a8dd8): mov w8, wzr; mov x26, xzr
            //   续接处           (0x2a8de0): add x9, ...
            //   "no-code2" 路径  (0x2a8e38): mov w10, wzr; mov x25, xzr
            //   续接处           (0x2a8e40): str w23, [x19, #8]
            //   ClassAccessor null-path (0x27d438): mov w8, wzr; str xzr; ...

            // 一个可供 x26/x25 指向的合法最小 shorty 描述符（只读静态数据）
            static const char kFakeShorty[] = "V";  // "void return, no params"

            // Crash #1 (0x2a8da4): corrupted param-type index causes out-of-bounds load
            // handles both MAPERR and ACCERR
            if (pc_off == 0x2a8da4UL) {
                uc->uc_mcontext.regs[8]  = 0;  // w8 = 0 (替代 mov w8, wzr)
                uc->uc_mcontext.regs[26] = reinterpret_cast<uintptr_t>(kFakeShorty);  // x26 → "V\0"
                uc->uc_mcontext.pc       = art_base + 0x2a8de0UL;  // 跳过 mov w8,wzr; mov x26,xzr
                gArtSkipCount++;
                LOGI("ART LoadMethod #1 fix: x26=fakeShorty pc→2a8de0 (n=%d fault=0x%lx)",
                     gArtSkipCount, fault_addr);
                return;
            }

            // Crash #2 (0x2a8db4): corrupted shorty ptr → give fake valid pointer
            if (pc_off == 0x2a8db4UL) {
                uc->uc_mcontext.regs[26] = reinterpret_cast<uintptr_t>(kFakeShorty);  // x26 → "V\0"
                uc->uc_mcontext.pc       = art_base + 0x2a8de0UL;
                gArtSkipCount++;
                LOGI("ART LoadMethod #2 fix: x26=fakeShorty pc→2a8de0 (n=%d fault=0x%lx)",
                     gArtSkipCount, fault_addr);
                return;
            }

            // Crash #4 (0x2a8e04): corrupted return-type index (second lookup) → skip to 2a8e40
            // equivalent to Crash #3 but triggered one stage earlier
            if (pc_off == 0x2a8e04UL) {
                uc->uc_mcontext.regs[10] = 0;  // w10 = 0
                uc->uc_mcontext.regs[25] = reinterpret_cast<uintptr_t>(kFakeShorty);  // x25 → "V\0"
                uc->uc_mcontext.pc       = art_base + 0x2a8e40UL;  // 跳过 mov w10,wzr; mov x25,xzr
                gArtSkipCount++;
                LOGI("ART LoadMethod #4 fix: x25=fakeShorty pc→2a8e40 (n=%d fault=0x%lx)",
                     gArtSkipCount, fault_addr);
                return;
            }

            // Crash #3 (0x2a8e14): corrupted return-type ptr → give fake valid pointer
            if (pc_off == 0x2a8e14UL) {
                uc->uc_mcontext.regs[10] = 0;  // w10 = 0 (替代 mov w10, wzr)
                uc->uc_mcontext.regs[25] = reinterpret_cast<uintptr_t>(kFakeShorty);  // x25 → "V\0"
                uc->uc_mcontext.pc       = art_base + 0x2a8e40UL;  // 跳过 mov w10,wzr; mov x25,xzr
                gArtSkipCount++;
                LOGI("ART LoadMethod #3 fix: x25=fakeShorty pc→2a8e40 (n=%d fault=0x%lx)",
                     gArtSkipCount, fault_addr);
                return;
            }

            // Crash #5 (0x27d3dc): ClassAccessor::ClassAccessor() with corrupted class_data_item ptr
            // x0=ClassAccessor*, x1=DexFile*, x2=corrupted class_data_item*, x3=class_def_idx
            //
            // 策略: 先从 DexFile::begin_ 读取原始 DEX 字节，恢复 class_data_off 字段，
            //       计算出正确的 class_data_item 指针，让 ClassAccessor 正常加载类方法。
            //   DEX header:  +0x20=file_size, +0x60=class_defs_size, +0x64=class_defs_off
            //   class_def_item (32B): +0x18=class_data_off
            //   correct ptr = dex_begin + class_data_off
            //
            // 如果 DEX 字节中的 class_data_off 也被 DexHelper 损坏，则回退到 null-path。
            if (pc_off == 0x27d3dcUL) {
                uintptr_t dex_file_ptr   = uc->uc_mcontext.regs[1];  // x1 = DexFile*
                uint32_t  class_def_idx  = (uint32_t)uc->uc_mcontext.regs[3];  // x3
                bool fixed = false;

                if (dex_file_ptr != 0) {
                    // DexFile layout (Android 13, ART with virtual destructor):
                    //   +0x00: vtable* (vtable pointer, NOT begin_!)
                    //   +0x08: begin_  (const uint8_t*, raw DEX = DEX header magic bytes)
                    //   +0x10: size_   (size_t)
                    //   +0x18: data_begin_ (const uint8_t*)
                    // class_data_item = begin_ + class_data_off (standard DEX)
                    uintptr_t dex_begin = *reinterpret_cast<volatile uintptr_t *>(dex_file_ptr + 0x08);

                    // Sanity: check DEX magic "dex\n" (little-endian = 0x0a786564)
                    if (dex_begin != 0 &&
                        (*reinterpret_cast<volatile uint32_t *>(dex_begin) == 0x0a786564u)) {

                        uint32_t dex_size       = *reinterpret_cast<volatile uint32_t *>(dex_begin + 0x20);
                        uint32_t class_defs_sz  = *reinterpret_cast<volatile uint32_t *>(dex_begin + 0x60);
                        uint32_t class_defs_off = *reinterpret_cast<volatile uint32_t *>(dex_begin + 0x64);

                        if (class_def_idx < class_defs_sz && class_defs_off + class_def_idx * 32 + 32 <= dex_size) {
                            uintptr_t cdi_addr     = dex_begin + class_defs_off + (uintptr_t)class_def_idx * 32;
                            uint32_t  class_data_off = *reinterpret_cast<volatile uint32_t *>(cdi_addr + 0x18);

                            // DexHelper 可能损坏 class_def_item+0x18 的 class_data_off。
                            // 优先从磁盘 APK/DEX 读回原始偏移，再 in-place 写回内存；
                            // 读不到时若内存偏移仍合法则直接用。
                            bool need_file_read = (class_data_off == 0 || class_data_off + 4 > dex_size);
                            if (need_file_read) {
                                LOGI("ClassAccessor: in-mem class_data_off=0x%x corrupted, trying file (n=%d)",
                                     class_data_off, gArtSkipCount + 1);
                            }

                            uint32_t file_class_data_off = 0;
                            uint32_t file_annotations_off = 0;
                            bool file_ok = try_read_class_def_item_from_file(
                                    dex_begin, class_def_idx, class_defs_off, class_defs_sz,
                                    &file_class_data_off, &file_annotations_off);

                            if (file_ok && file_class_data_off > 0 && file_class_data_off + 4 <= dex_size) {
                                *reinterpret_cast<volatile uint32_t *>(cdi_addr + 0x18) = file_class_data_off;
                                uintptr_t correct_ptr = dex_begin + file_class_data_off;
                                uc->uc_mcontext.regs[2] = correct_ptr;
                                uc->uc_mcontext.regs[9] = correct_ptr;
                                fixed = true;
                                LOGI("ClassAccessor fix: file ptr=0x%lx data_off=0x%x idx=%u (n=%d)",
                                     correct_ptr, file_class_data_off, class_def_idx, gArtSkipCount + 1);
                            } else if (!need_file_read && class_data_off > 0 && class_data_off + 4 <= dex_size) {
                                uintptr_t correct_ptr = dex_begin + class_data_off;
                                uc->uc_mcontext.regs[2] = correct_ptr;
                                uc->uc_mcontext.regs[9] = correct_ptr;
                                fixed = true;
                                LOGI("ClassAccessor fix: in-mem ptr=0x%lx data_off=0x%x idx=%u (n=%d)",
                                     correct_ptr, class_data_off, class_def_idx, gArtSkipCount + 1);
                            } else {
                                LOGI("ClassAccessor: file read failed and in-mem also bad (n=%d)",
                                     gArtSkipCount + 1);
                            }
                        }
                    }
                }

                if (!fixed) {
                    // Fallback: empty-class null-path
                    uc->uc_mcontext.pc = art_base + 0x27d438UL;
                    LOGI("ClassAccessor fix: null-path fallback (n=%d fault=0x%lx)",
                         gArtSkipCount + 1, fault_addr);
                }
                gArtSkipCount++;
                return;
            }

            // Crash #6 (0x2fb464): annotations::MethodIsNeverCompile() with corrupted annotations_off_
            // x0=DexFile&, x1=ClassDef&, w2=method_idx
            // ClassDef+0x14 = annotations_off_ (also corrupted by DexHelper)
            // x10 = data_begin_ + annotations_off_ → out-of-range pointer
            // ldr w8, [x10, 8] → reads annotated_methods_size → CRASH (fault > 0x10000)
            //
            // 安全出口: 0x2fb580 (mov w21,wzr → and w0,w21,1 → ret → 返回 false)
            // 返回 false = "该方法没有 NeverCompile 注解" → ART 正常编译方法
            if (pc_off == 0x2fb464UL) {
                uc->uc_mcontext.pc = art_base + 0x2fb580UL;
                gArtSkipCount++;
                LOGI("ART MethodIsNeverCompile #6 fix: annotations_off corrupted, pc→2fb580 (n=%d fault=0x%lx)",
                     gArtSkipCount, fault_addr);
                return;
            }

            // LoadNativeLibrary 成功路径：ldrb w8, [x24, #9]。
            // x24 被自毁打脏时不要 pc+4，否则下一条会 blr 到非法地址。
            {
                uint32_t ins = 0;
                if (safe_read_bytes(pc, &ins, sizeof(ins)) && ins == 0x39402708u) {
                    uintptr_t old = static_cast<uintptr_t>(uc->uc_mcontext.regs[24]);
                    refill_jni_onload_regs(uc, pc, static_cast<uintptr_t>(uc->uc_mcontext.sp),
                                           untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[29])));
                    uintptr_t now = static_cast<uintptr_t>(uc->uc_mcontext.regs[24]);
                    uint8_t flag = 0;
                    if (now != old && now > 0x10000 && safe_read_bytes(now + 9, &flag, sizeof(flag))) {
                        LOGI("ART x24 refill: pc_off=0x%lx x24=0x%lx", pc_off, now);
                        return;
                    }
                }
            }

            // ─── 通用后备：仅在有限次数内使用（防止死循环） ───
            if (gArtSkipCount < 50) {
                int zeroed = 0;
                for (int i = 0; i < 31; i++) {
                    uintptr_t r = (uintptr_t)uc->uc_mcontext.regs[i];
                    // x0=JNI_VERSION_1_6（0x10006）和脏 x24 会落在 fault±32 里，不能清。
                    if (r >= 0x10000 && r <= 0x10008) continue;
                    if (r == fault_addr ||
                        (fault_addr >= 32U && r >= fault_addr - 32U && r <= fault_addr + 32U)) {
                        uc->uc_mcontext.regs[i] = 0;
                        zeroed++;
                    }
                }
                uc->uc_mcontext.pc = pc + 4;
                gArtSkipCount++;
                LOGI("ART corruption skip #%d (generic): code=%d pc=0x%lx pc_off=0x%lx fault=0x%lx zeroed=%d art_base=0x%lx",
                     gArtSkipCount, info->si_code, pc, pc - art_base, fault_addr, zeroed, art_base);
                return;
            }
        }
    }

    // 入口被改到 boot.art 的数据页：Class::AllocObject 对 x8 做 blr，SEGV_ACCERR。
    // 情形0 只认 MAPERR，盖不住这次。把被调用寄存器换成解释桥再执行这条 blr。
    if (is_main && info->si_code == SEGV_ACCERR &&
        untag_ptr(fault_addr) == untag_ptr(pc) && gArtSkipCount < 8 &&
        gQuickToInterp > 0x10000) {
        uintptr_t lr = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
        uint32_t prev = 0;
        if (lr > 0x10000 && safe_read_bytes(lr - 4, &prev, sizeof(prev)) &&
            (prev & 0xFFFFFC1Fu) == 0xD63F0000u) {
            int rn = static_cast<int>((prev >> 5) & 31u);
            uc->uc_mcontext.regs[rn] = gQuickToInterp;
            uc->uc_mcontext.pc = lr - 4;
            gArtSkipCount++;
            LOGI("nx blr retry: x%d=interpreter pc=0x%lx fault=0x%lx", rn, lr - 4, fault_addr);
            return;
        }
    }

    // blr 跳进非法地址时 LR 已经指向下一条。回到 LoadNativeLibrary 时必须交
    // JNI_VERSION_1_6，并尽量填回 x20/x24。交 0 会走进 Bad JNI version，
    // 脏寄存器让 error_msg 的 memcpy 变成第二次 SIGSEGV。
    if (is_main && gArtSkipCount < 8) {
        uintptr_t lr = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
        uintptr_t art = gLibartBiasCache;
        uintptr_t upc = untag_ptr(pc);
        uint32_t prev = 0;
        bool userspace = upc >= 0x10000 && (upc & 3) == 0 && upc < 0x0000800000000000ULL;
        bool call = lr > 0x10000 && safe_read_bytes(lr - 4, &prev, sizeof(prev)) &&
                    ((prev & 0xFFFFFC1Fu) == 0xD63F0000u || (prev & 0xFC000000u) == 0x94000000u);
        if (!userspace && call && art != 0 && lr >= art && lr < art + 0x3000000UL) {
            if (try_return_from_jni_onload(uc)) {
                ++gMainSuicideTries;
                gArtSkipCount++;
                return;
            }
            uintptr_t fp = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[29]));
            uintptr_t sp = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.sp));
            if (fp > 0xe0 && (fp & 0xF) == 0) {
                sp = fp - 0xe0;
                uc->uc_mcontext.sp = sp;
                uc->uc_mcontext.regs[29] = fp;
            }
            refill_jni_onload_regs(uc, lr, sp, fp);
            uc->uc_mcontext.pc = lr;
            uc->uc_mcontext.regs[0] = 0x10006;
            ++gMainSuicideTries;
            gArtSkipCount++;
            LOGI("bad indirect resume: pc=0x%lx fault=0x%lx -> lr=0x%lx x0=JNI_VERSION_1_6",
                 pc, fault_addr, lr);
            return;
        }
    }

    // 不是我们要拦截的崩溃，转发给原 handler（通常是 ART 自己的 SIGSEGV 处理）
    forward_to_original(sig, info, uctx);
}

static bool gSigInstalled = false;

static bool install_sigsegv_handler() {
    // 记录主线程 tid（此时在主线程调用）。
    // Zygote 里装过一次之后，子进程再进来只刷新 tid，不能再次 sigaction，
    // 否则 gOldSig* 会变成我们自己的处理函数。
    gMainTid = static_cast<pid_t>(syscall(SYS_gettid));
    // 检测是否为子进程（cmdline 含 ":"，如 com.cgbchina.xpt:push）
    {
        char cbuf[256] = {};
        int cfd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
        if (cfd >= 0) {
            ssize_t cn = read(cfd, cbuf, sizeof(cbuf) - 1);
            close(cfd);
            for (ssize_t ci = 0; ci < cn; ++ci) {
                if (cbuf[ci] == ':') { gIsSubProcess = true; break; }
            }
        }
    }
    // 在安装前缓存 so bias（handler 里不能调 dl_iterate_phdr）
    gLibartBiasCache    = so_bias("libart.so");
    gDexHelperBiasCache = so_bias(kDexHelperSo);
    LOGI("bias cache: libart=0x%lx dexhelper=0x%lx main_tid=%d sub=%d",
         gLibartBiasCache, gDexHelperBiasCache, gMainTid, (int)gIsSubProcess);
    if (gSigInstalled) return true;

    struct sigaction sa{};
    sa.sa_sigaction = dexhelper_sigsegv_handler;
    sa.sa_flags     = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, &gOldSigsegv) != 0) {
        LOGW("failed to install SIGSEGV handler: %s", strerror(errno));
        return false;
    }
    if (sigaction(SIGBUS, &sa, &gOldSigbus) != 0) {
        LOGW("failed to install SIGBUS handler: %s", strerror(errno));
        return false;
    }
    if (sigaction(SIGILL, &sa, &gOldSigill) != 0) {
        LOGW("failed to install SIGILL handler: %s", strerror(errno));
        // SIGILL 是可选的，失败不阻止整体安装
    }
    gSigInstalled = true;
    LOGI("installed DexHelper suicide SIGSEGV/SIGBUS handler");
    return true;
}

#if defined(__aarch64__)
constexpr size_t kJumpSize = 16;

struct InlineHook {
    void *target = nullptr;
    uint8_t orig[kJumpSize]{};
};

InlineHook gDlopenHook;

void write_abs_jump(void *from, void *to) {
    uint32_t ins[4];
    ins[0] = 0x58000050u;
    ins[1] = 0xD61F0200u;
    std::memcpy(&ins[2], &to, sizeof(to));
    std::memcpy(from, ins, sizeof(ins));
}

// ─── pthread_create hook ───────────────────────────────────────────────────────
// 在 orig_android_dlopen_ext 调用前 hook pthread_create，把 DexHelper 创建的所有
// 线程包裹成"等 gDexLoading=false 才开始执行"，确保 GOT patch 先于 timer thread。

static bool hook_pthread_create() {
    void *sym = dlsym(RTLD_DEFAULT, "pthread_create");
    if (!sym) { LOGW("pthread_create not found"); return false; }
    void *target = unwrap_b_stub(sym);
    void *tramp = mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tramp == MAP_FAILED) { LOGW("pthread tramp mmap failed"); return false; }
    std::memcpy(tramp, target, 16);
    write_abs_jump(reinterpret_cast<char *>(tramp) + 16,
                   reinterpret_cast<char *>(target) + 16);
    gOrigPthreadCreate = reinterpret_cast<PthreadCreateFn>(tramp);
    gPthreadHook.target = target;
    std::memcpy(gPthreadHook.orig, target, 16);
    if (!mprotect_rwx(target, 16)) { LOGW("mprotect pthread failed"); return false; }
    write_abs_jump(target, reinterpret_cast<void *>(&my_pthread_create));
    __builtin___clear_cache(reinterpret_cast<char *>(target),
                            reinterpret_cast<char *>(target) + 16);
    LOGI("hooked pthread_create at %p via %p", target, tramp);
    return true;
}

static void unhook_pthread_create() {
    if (!gPthreadHook.target) return;
    std::memcpy(gPthreadHook.target, gPthreadHook.orig, 16);
    __builtin___clear_cache(reinterpret_cast<char *>(gPthreadHook.target),
                            reinterpret_cast<char *>(gPthreadHook.target) + 16);
    gPthreadHook.target = nullptr;
    LOGI("unhooked pthread_create");
}

// ─── mprotect hook：在 DexHelper DT_INIT_ARRAY 解密完成后同步 patch isHooked ──
// Bangcle DexHelper v2 在 DT_INIT_ARRAY 解密代码后调用 mprotect(PROT_EXEC) 恢复权限。
// 此 hook 捕获该调用，立即将 isHooked() patch 为返回 0，
// 确保 JNI_OnLoad 调用 isHooked() 时认为没有 Xposed hook。

using MprotectFn = int (*)(void*, size_t, int);
static MprotectFn gOrigMprotect = nullptr;
static thread_local bool gInMprotectHook = false; // 防止递归

struct MprotectHookInfo {
    void *target = nullptr;
    uint8_t orig[kJumpSize]{};
};
static MprotectHookInfo gMprotectHookInfo;

static int hooked_mprotect(void *addr, size_t len, int prot) {
    // 防止 patch_ret0_at 内部调用 mprotect 时递归进入
    if (gInMprotectHook) return gOrigMprotect(addr, len, prot);

    int ret = gOrigMprotect(addr, len, prot);

    // 仅在 DexHelper 加载期间且目标包含 PROT_EXEC 时处理。
    // 邮储没有 isHooked@0x32780（那里是函数中部的 STR）。先拆自毁，
    // 只有该地址已经是函数序言时才改成 ret 0。
    if (ret == 0 && gDexLoading.load(std::memory_order_acquire) &&
        (prot & PROT_EXEC)) {

        uintptr_t bias = gDexHelperBiasCache;
        if (bias == 0) {
            bias = so_bias(kDexHelperSo);
            if (bias != 0) gDexHelperBiasCache = bias;
        }
        uintptr_t a = reinterpret_cast<uintptr_t>(addr);
        if (bias != 0 && a >= bias && a < bias + 0x200000UL) {
            uintptr_t ih_addr = bias + kIsHookedOffset;
            LOGI("mprotect hook: DexHelper exec addr=0x%lx len=0x%lx; probe@0x%lx",
                 a, len, ih_addr);
            if (proc_is_cgb()) {
                // 广发银行（CGB）DexHelper：0x32780 是合法的 isHooked 函数入口。
                // 解密完成后 mprotect PROT_EXEC 触发此 hook，此时正是 patch 的最佳时机。
                // 注意：不能在此持 gPatchMu，否则 patch_ret0_at→mprotect_rwx→mprotect()
                // 会再次进入本函数，试图加同一把锁，导致同线程自死锁。
                // 用 gInMprotectHook = true 防止 patch_ret0_at 内的 mprotect 触发递归。
                gInMprotectHook = true;
                if (!gPatchedIsHooked) {
                    if (patch_ret0_at(reinterpret_cast<void*>(ih_addr), "isHooked.cgb.mprotect"))
                        gPatchedIsHooked = true;
                }
                if (!gPatchedSuicide) {
                    uintptr_t su_addr = bias + kSuicideOffset;
                    if (patch_ret0_at(reinterpret_cast<void*>(su_addr), "suicide.cgb.mprotect"))
                        gPatchedSuicide = true;
                }
                gInMprotectHook = false;
            } else {
                // 工商等其它行：0x32780 落在函数中部，改 ret0 会让 JNI_OnLoad 中途返回，
                // ART 随后在 "Bad JNI version" 里对野指针 memcpy（启动闪退）。
                LOGI("mprotect hook: skip fixed isHooked offset 0x%lx", ih_addr);
                (void)ih_addr;
            }
        }
    }
    return ret;
}

static bool install_mprotect_hook() {
    void *sym = dlsym(RTLD_DEFAULT, "mprotect");
    if (!sym) { LOGW("mprotect not found"); return false; }
    void *target = unwrap_b_stub(sym);
    void *tramp = mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tramp == MAP_FAILED) { LOGW("mprotect tramp mmap failed"); return false; }
    std::memcpy(tramp, target, kJumpSize);
    write_abs_jump(reinterpret_cast<char *>(tramp) + kJumpSize,
                   reinterpret_cast<char *>(target) + kJumpSize);
    gOrigMprotect = reinterpret_cast<MprotectFn>(tramp);
    gMprotectHookInfo.target = target;
    std::memcpy(gMprotectHookInfo.orig, target, kJumpSize);
    if (!mprotect_rwx(target, kJumpSize)) { LOGW("mprotect rwx failed"); return false; }
    write_abs_jump(target, reinterpret_cast<void *>(&hooked_mprotect));
    __builtin___clear_cache(reinterpret_cast<char *>(target),
                            reinterpret_cast<char *>(target) + kJumpSize);
    LOGI("hooked mprotect at %p via %p", target, tramp);
    return true;
}

static void uninstall_mprotect_hook() {
    if (!gMprotectHookInfo.target) return;
    std::memcpy(gMprotectHookInfo.target, gMprotectHookInfo.orig, kJumpSize);
    __builtin___clear_cache(reinterpret_cast<char *>(gMprotectHookInfo.target),
                            reinterpret_cast<char *>(gMprotectHookInfo.target) + kJumpSize);
    gMprotectHookInfo.target = nullptr;
    LOGI("unhooked mprotect");
}

// ─── dl_iterate_phdr hook：拦截 DexHelper 对已加载库的枚举（Xposed 检测）────
// dl_iterate_phdr 是 libc 函数，无法被直接 syscall 替代。
// DexHelper 的 isHooked() 通过 dl_iterate_phdr 枚举加载的 so 名称，
// 寻找 xposed/lsposed/zygisk 等特征字符串。
// 在 DexHelper 加载期间（gDexLoading=true）返回 0（空列表），
// 让 isHooked() 认为没有 hook，从而跳过数据损坏逻辑。

using DlIterPhdrFn = int (*)(int(*)(struct dl_phdr_info*, size_t, void*), void*);
static DlIterPhdrFn gOrigDlIterPhdr = nullptr;

struct DlIterHookInfo {
    void *target = nullptr;
    uint8_t orig[kJumpSize]{};
};
static DlIterHookInfo gDlIterHookInfo;

// 判断库路径/名称是否属于 Xposed/LSPosed/Zygisk 注入框架
static bool is_xposed_lib(const char *name) {
    if (!name || !*name) return false;
    // 大小写不敏感简单匹配：检查常见 hook 框架特征
    static const char *kPatterns[] = {
        "xposed", "Xposed",
        "lsposed", "LSPosed", "lsplant", "liblspd",
        "zygisk",  "Zygisk",
        "edxposed","EdXposed",
        "taichi",  "Taichi",
        "riru",    "Riru",
        "yahfa",   "whale",
        "youzeng", "libyouzeng", // 本模块 so / apk 路径
        nullptr
    };
    for (int i = 0; kPatterns[i]; ++i) {
        if (std::strstr(name, kPatterns[i])) return true;
    }
    return false;
}

// 线程局部存储：传递过滤回调的上下文（避免闭包 / 结构体指针引发 BTI 问题）
static thread_local int (*g_tls_user_cb)(struct dl_phdr_info *, size_t, void *) = nullptr;
static thread_local void *g_tls_user_data = nullptr;
static thread_local int   g_tls_hidden    = 0;
static thread_local bool  g_tls_in_filter = false;  // 递归保护

// 过滤回调：非 static，确保编译器为其生成 BTI C 着陆点（间接调用需要）
int dl_iter_filter_cb_global(struct dl_phdr_info *info, size_t size, void * /*arg*/) {
    if (is_xposed_lib(info->dlpi_name)) {
        g_tls_hidden++;
        return 0;  // skip Xposed lib, continue iteration
    }
    return g_tls_user_cb(info, size, g_tls_user_data);
}

static int hooked_dl_iterate_phdr(int (*callback)(struct dl_phdr_info*, size_t, void*),
                                   void *data) {
    // 此函数仅在 dl_iterate_phdr hook 安装期间（DexHelper 加载阶段）被调用。
    // 绝不使用 gOrigDlIterPhdr trampoline：trampoline 复制了原始函数的前 16 字节，
    // 其中含 PC 相对指令，从 trampoline 地址执行时跳转目标错误 → SIGILL。
    //
    // 策略：临时恢复原始字节 → 直接调用原始地址 → 重新安装 hook。
    // 对递归调用（DexHelper 回调内再次调用 dl_iterate_phdr）：
    //   hook 已被外层调用恢复，此时直接调用原始函数（hook 未安装）。

    void *fn_target = gDlIterHookInfo.target;
    if (!fn_target) return 0;

    bool outer = !g_tls_in_filter;

    // 保存外层上下文（递归安全）
    auto saved_cb      = g_tls_user_cb;
    auto saved_data    = g_tls_user_data;
    auto saved_hidden  = g_tls_hidden;

    g_tls_user_cb   = callback;
    g_tls_user_data = data;
    g_tls_hidden    = 0;
    g_tls_in_filter = true;

    auto real_fn = reinterpret_cast<DlIterPhdrFn>(fn_target);
    int ret;

    if (outer) {
        // 外层调用：hook 仍安装 → 恢复原始字节 → 调用 → 重新 hook
        std::memcpy(fn_target, gDlIterHookInfo.orig, kJumpSize);
        __builtin___clear_cache(reinterpret_cast<char *>(fn_target),
                                reinterpret_cast<char *>(fn_target) + kJumpSize);

        ret = real_fn(dl_iter_filter_cb_global, nullptr);

        write_abs_jump(fn_target, reinterpret_cast<void *>(&hooked_dl_iterate_phdr));
        __builtin___clear_cache(reinterpret_cast<char *>(fn_target),
                                reinterpret_cast<char *>(fn_target) + kJumpSize);

        LOGI("dl_iterate_phdr filtered (outer): ret=%d hidden=%d", ret, g_tls_hidden);
    } else {
        // 递归调用：外层已恢复原始字节（hook 未安装），直接调用即可
        // 重新安装 hook 由外层负责
        ret = real_fn(dl_iter_filter_cb_global, nullptr);
        LOGI("dl_iterate_phdr filtered (inner): ret=%d hidden=%d", ret, g_tls_hidden);
    }

    // 恢复外层上下文
    g_tls_in_filter = !outer;
    g_tls_user_cb   = saved_cb;
    g_tls_user_data = saved_data;
    g_tls_hidden    = saved_hidden;

    return ret;
}

static bool install_dl_iterate_phdr_hook() {
    void *sym = dlsym(RTLD_DEFAULT, "dl_iterate_phdr");
    if (!sym) { LOGW("dl_iterate_phdr not found"); return false; }
    void *target = unwrap_b_stub(sym);
    void *tramp = mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tramp == MAP_FAILED) { LOGW("dl_iter tramp mmap failed"); return false; }
    std::memcpy(tramp, target, kJumpSize);
    write_abs_jump(reinterpret_cast<char *>(tramp) + kJumpSize,
                   reinterpret_cast<char *>(target) + kJumpSize);
    gOrigDlIterPhdr = reinterpret_cast<DlIterPhdrFn>(tramp);
    gDlIterHookInfo.target = target;
    std::memcpy(gDlIterHookInfo.orig, target, kJumpSize);
    if (!mprotect_rwx(target, kJumpSize)) { LOGW("mprotect dl_iter failed"); return false; }
    write_abs_jump(target, reinterpret_cast<void *>(&hooked_dl_iterate_phdr));
    __builtin___clear_cache(reinterpret_cast<char *>(target),
                            reinterpret_cast<char *>(target) + kJumpSize);
    LOGI("hooked dl_iterate_phdr at %p via %p", target, tramp);
    return true;
}

static void uninstall_dl_iterate_phdr_hook() {
    if (!gDlIterHookInfo.target) return;
    std::memcpy(gDlIterHookInfo.target, gDlIterHookInfo.orig, kJumpSize);
    __builtin___clear_cache(reinterpret_cast<char *>(gDlIterHookInfo.target),
                            reinterpret_cast<char *>(gDlIterHookInfo.target) + kJumpSize);
    gDlIterHookInfo.target = nullptr;
    LOGI("unhooked dl_iterate_phdr");
}

// ─── isHooked 竞争补丁线程 ────────────────────────────────────────────────────
//
// 目标：在 DexHelper 的 DT_INIT_ARRAY 完成（代码解密）之后、JNI_OnLoad 调用
// isHooked() 之前，把 isHooked() patch 为直接返回 0。
// 这样 DexHelper 认为没有 hook，不会损坏 DEX/OAT 数据。
//
// 时机：
//   主线程在 gOrigDlopenExt 里阻塞，此线程在另一个核上跑。
//   DT_INIT_ARRAY 解密需要约 10–50ms；解密完成后 JNI_OnLoad 才开始。
//   只要在 JNI_OnLoad 调用 isHooked() 之前完成 patch 即可。

// dl_iterate_phdr 的 hook 会临时拆跳板，扫描线程再调用会和主线程互相写坏。
// 基址直接从 maps 取：DexHelper 第一个 LOAD 的 p_vaddr 是 0，映射起点就是 bias。
static uintptr_t so_base_from_maps(const char *name) {
    int fd = static_cast<int>(syscall(SYS_openat, AT_FDCWD, "/proc/self/maps", O_RDONLY, 0));
    if (fd < 0) return 0;
    char buf[1024];
    char line[512];
    int line_len = 0;
    uintptr_t best = 0;
    while (true) {
        ssize_t n = syscall(SYS_read, fd, buf, sizeof(buf));
        if (n <= 0) break;
        for (ssize_t i = 0; i < n; ++i) {
            char c = buf[i];
            if (line_len < static_cast<int>(sizeof(line)) - 1) line[line_len++] = c;
            if (c != '\n') continue;
            line[line_len] = '\0';
            line_len = 0;
            if (std::strstr(line, name) == nullptr) continue;
            if (std::strstr(line, "r-xp") == nullptr && std::strstr(line, "rwxp") == nullptr) continue;
            const char *p = line;
            uintptr_t lo = 0;
            while (*p) {
                char ch = *p;
                if (ch >= '0' && ch <= '9') { lo = (lo << 4) + static_cast<uintptr_t>(ch - '0'); ++p; }
                else if (ch >= 'a' && ch <= 'f') { lo = (lo << 4) + static_cast<uintptr_t>(ch - 'a' + 10); ++p; }
                else if (ch >= 'A' && ch <= 'F') { lo = (lo << 4) + static_cast<uintptr_t>(ch - 'A' + 10); ++p; }
                else break;
            }
            if (lo != 0 && (best == 0 || lo < best)) best = lo;
        }
    }
    syscall(SYS_close, fd);
    return best;
}

static void *ishooked_race_patcher(void *) {
    // 尽量提升优先级，抢在 JNI_OnLoad 前完成 patch
    struct sched_param sp{};
    sp.sched_priority = sched_get_priority_max(SCHED_FIFO);
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);  // 失败时忽略

    uintptr_t bias = 0;

    int quiet = 0;
    for (int i = 0; i < 8000 && gDexLoading.load(std::memory_order_acquire); ++i) {
        if (bias == 0) {
            bias = so_base_from_maps(kDexHelperSo);
            if (bias != 0) {
                if (gDexHelperBiasCache == 0) gDexHelperBiasCache = bias;
                LOGI("race-patcher: maps bias=0x%lx", bias);
            }
        }
        // 只等映射，不改指令。工商对指令修改会走 syscall SIGKILL。
        if (bias != 0 && ++quiet >= 4) break;
        struct timespec ts = {0, 250000}; // 250 μs
        nanosleep(&ts, nullptr);
    }
    LOGI("race-patcher: bias=0x%lx", bias);
    if (bias == 0) {
        LOGI("race-patcher: DexHelper not mapped, give up");
        return nullptr;
    }

    if (!proc_is_cgb()) {
        // 固定偏移 0x32780 只属于其它行的 isHooked。工商 DexHelper 上这里不是函数入口，
        // 改成 ret 0 会把 JNI_OnLoad 从函数中部直接返回，寄存器不恢复。
        LOGI("race-patcher: skip fixed isHooked offset bias=0x%lx off=0x%lx",
             bias, kIsHookedOffset);
        return nullptr;
    }

    // 广发银行（CGB）：0x32780 是 isHooked 函数入口。
    // DexHelper 在 DT_INIT_ARRAY 里解密代码段（rwx 段），解密后该地址变为合法函数序言。
    // 等待解密完成（first instruction looks like a function prologue），再 patch。
    uintptr_t ih = bias + kIsHookedOffset;
    for (int wait = 0; wait < 2000; ++wait) {
        uint32_t insn = 0;
        if (safe_read_bytes(ih, &insn, sizeof(insn)) && looks_like_fn_prologue(insn)) {
            LOGI("race-patcher: CGB isHooked@0x%lx decrypted insn=0x%x, patching...", ih, insn);
            // 注意：不能持 gPatchMu，否则 patch_ret0_at→mprotect_rwx→mprotect()
            // 会进入 hooked_mprotect，该 hook 若也试图加 gPatchMu 则自死锁。
            // 用 gInMprotectHook=true 阻止 patch 期间的 mprotect 触发 hook 逻辑。
            gInMprotectHook = true;
            if (!gPatchedIsHooked) {
                if (patch_ret0_at(reinterpret_cast<void*>(ih), "isHooked.cgb.race"))
                    gPatchedIsHooked = true;
            }
            if (!gPatchedSuicide) {
                uintptr_t su = bias + kSuicideOffset;
                if (patch_ret0_at(reinterpret_cast<void*>(su), "suicide.cgb.race"))
                    gPatchedSuicide = true;
            }
            gInMprotectHook = false;
            LOGI("race-patcher: CGB done isHooked=%d suicide=%d",
                 (int)gPatchedIsHooked, (int)gPatchedSuicide);
            return nullptr;
        }
        struct timespec ts = {0, 500000};  // 500 μs
        nanosleep(&ts, nullptr);
    }
    LOGI("race-patcher: CGB wait timeout, isHooked not decrypted yet");
    return nullptr;
}

static bool gRacePatcherStarted = false;

static void launch_ishooked_patcher() {
    if (gRacePatcherStarted) return;
    gRacePatcherStarted = true;
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&t, &attr, ishooked_race_patcher, nullptr) == 0) {
        LOGI("isHooked race-patcher thread launched");
    } else {
        LOGW("failed to launch isHooked race-patcher");
        gRacePatcherStarted = false;
    }
    pthread_attr_destroy(&attr);
}

// ─── 延迟补丁线程 ──────────────────────────────────────────────────────────────

static bool gDelayedPatchStarted = false;

static void *delayed_patch_thread(void *) {
    // 此线程仅作备份扫描——同步 patch（patch_dexhelper 步骤④）已在 dlopen 返回后
    // 立即执行，理论上 timer thread 尚未被 OS 调度。
    // 万一同步 patch 因时序问题失效，这里作 10ms 后的双重保障。
    struct timespec ts = {0, 10'000'000};  // 10ms (原 20ms 改短)
    nanosleep(&ts, nullptr);

    uintptr_t bias = so_bias(kDexHelperSo);
    if (bias == 0) { return nullptr; }

    uintptr_t stub_addr = reinterpret_cast<uintptr_t>(&youzeng_suicide_bypass_stub);
    static const uintptr_t kSuicideGot[] = {0xFC850, 0xFC930};
    for (uintptr_t off : kSuicideGot) {
        uintptr_t *slot = reinterpret_cast<uintptr_t *>(bias + off);
        uintptr_t  val  = *slot;
        if (val != 0 && val != stub_addr) {
            *slot = stub_addr;
            LOGI("backup patch: GOT[base+0x%lx] 0x%lx -> stub", off, val);
        }
    }

    // 额外：扫描 data 段找到所有外部函数指针，打印备查
    SegList dh_segs{kDexHelperSo, {}, 0};
    dl_iterate_phdr(phdr_segs_cb, &dh_segs);
    uintptr_t dh_start = (dh_segs.n > 0) ? dh_segs.segs[0].start : 0;
    uintptr_t dh_end   = 0;
    for (int si = 0; si < dh_segs.n; ++si) {
        uintptr_t e = dh_segs.segs[si].start + dh_segs.segs[si].size;
        if (e > dh_end) dh_end = e;
    }

    // 仅打印从未被替换的外部指针（帮助找出遗漏的自毁偏移）
    int ext_count = 0;
    for (uintptr_t off = 0xF8000; off < 0x108000; off += 8) {
        uintptr_t *slot = reinterpret_cast<uintptr_t *>(bias + off);
        uintptr_t  val  = *slot;
        if (val == 0 || val == stub_addr) continue;
        if (val >= dh_start && val < dh_end) continue;
        if ((val >> 32) < 0x60 || (val >> 32) > 0x7f) continue;
        if (val & 1) continue;
        LOGI("diag: data[0x%lx]=0x%lx", off, val);
        if (++ext_count > 80) { LOGI("diag: (truncated)"); break; }
    }
    return nullptr;
}

static void launch_delayed_patch() {
    if (gDelayedPatchStarted) return;
    gDelayedPatchStarted = true;
    pthread_t t;
    if (pthread_create(&t, nullptr, delayed_patch_thread, nullptr) == 0) {
        pthread_detach(t);
        LOGI("delayed patch thread launched");
    } else {
        LOGW("failed to launch delayed patch thread");
        gDelayedPatchStarted = false;
    }
}

// 建行 legacy：dlopen 返回时 JNI_OnLoad 已经跑完。自毁就发生在 JNI_OnLoad 里，
// 所以在调用原始 dlopen 的同时，等代码段变成可执行后立刻改 isHooked / 自毁入口。
// 不挂钩 mprotect / dl_iterate_phdr，那些挂钩本身会被壳当成注入。
static std::atomic<bool> gCcbRace{false};

static void *ccb_legacy_patcher(void *) {
    for (int i = 0; i < 4000 && gCcbRace.load(std::memory_order_acquire); ++i) {
        uintptr_t bias = so_base_from_maps(kDexHelperSo);
        if (bias != 0) {
            std::lock_guard<std::mutex> lock(gPatchMu);
            if (gDexHelperBiasCache == 0) gDexHelperBiasCache = bias;
            if (!gPatchedIsHooked &&
                patch_ret0_at(reinterpret_cast<void *>(bias + kIsHookedOffset), "isHooked.race")) {
                gPatchedIsHooked = true;
            }
            if (!gPatchedSuicide &&
                patch_ret0_at(reinterpret_cast<void *>(bias + kSuicideOffset), "sub_31C64.race")) {
                gPatchedSuicide = true;
            }
            LOGI("ccb legacy race patched bias=0x%lx isHooked=%d suicide=%d",
                 bias, (int)gPatchedIsHooked, (int)gPatchedSuicide);
            gCcbRace.store(false, std::memory_order_release);
            return nullptr;
        }
        struct timespec ts = {0, 200000};
        nanosleep(&ts, nullptr);
    }
    return nullptr;
}

static void launch_ccb_legacy_patcher() {
    gCcbRace.store(true, std::memory_order_release);
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (pthread_create(&t, &attr, ccb_legacy_patcher, nullptr) != 0) {
        gCcbRace.store(false, std::memory_order_release);
        LOGW("failed to launch ccb legacy patcher");
    }
    pthread_attr_destroy(&attr);
}

void *hooked_android_dlopen_ext(const char *filename, int flags, const void *extinfo) {
    if (gBypassMode != 2) {
        bool is_dexhelper = (filename != nullptr && std::strstr(filename, "DexHelper") != nullptr);
        if (is_dexhelper) launch_ccb_legacy_patcher();
        void *handle = gOrigDlopenExt(filename, flags, extinfo);
        if (is_dexhelper) gCcbRace.store(false, std::memory_order_release);
        if (filename != nullptr && std::strstr(filename, "DexHelper") != nullptr) {
            LOGI("dlopen DexHelper path=%s handle=%p", filename, handle);
            try_patch_dexhelper(handle);
        } else {
            try_patch_dexhelper(nullptr);
        }
        if (filename != nullptr && std::strstr(filename, "mp-securitycomponent") != nullptr) {
            LOGI("dlopen mp-security path=%s handle=%p", filename, handle);
            try_patch_mp(handle);
        } else {
            try_patch_mp(nullptr);
        }
        return handle;
    }
    bool is_dexhelper = (filename != nullptr && std::strstr(filename, "DexHelper") != nullptr);
    if (is_dexhelper) {
        gDexLoading.store(true, std::memory_order_release);
        // ① dl_iterate_phdr：挡住 isHooked() 枚举到 LSPosed/模块 so
        install_dl_iterate_phdr_hook();
        // ② mprotect：DT_INIT_ARRAY 解密完成后同步 patch isHooked → ret 0
        install_mprotect_hook();
        // ③ pthread_create：延后 DexHelper timer（保持 hook，不在 dlopen 后立刻卸）
        hook_pthread_create();
        // ④ race-patcher：抢在 JNI_OnLoad 前把 isHooked patch 掉
        //    ACCERR 已被 SIGSEGV handler 按 fault∈DexHelper 吞掉，不会拖死进程
        launch_ishooked_patcher();
    }

    void *handle = gOrigDlopenExt(filename, flags, extinfo);

    if (is_dexhelper) {
        LOGI("dlopen DexHelper path=%s handle=%p", filename, handle);
        uintptr_t dh_b = so_bias(kDexHelperSo);
        if (dh_b != 0) gDexHelperBiasCache = dh_b;
        try_patch_dexhelper(handle);  // 含 suicide 内存扫描
        // 注意：dl_iterate_phdr hook 永久保留！
        // isHooked() 常在 JNI_OnLoad / 业务启动后才调用；过早卸载会让它重新枚举到 LSPosed。
        uninstall_mprotect_hook();
        // 不要在这里放行。DexHelper 的工人线程会改 ART 方法入口，
        // 若在 newApplication 的 AllocObject 之前跑起来，就会跳进不可执行的 boot.art 闪退。
        // 放行改到主线程消息末尾，见 NativeBypassBridge.releaseDexGateLater。
        LOGI("DexHelper load gate held until application alloc");
    } else {
        try_patch_dexhelper(nullptr);
    }
    if (filename != nullptr && std::strstr(filename, "mp-securitycomponent") != nullptr) {
        LOGI("dlopen mp-security path=%s handle=%p", filename, handle);
        try_patch_mp(handle);
    } else {
        try_patch_mp(nullptr);
    }
    return handle;
}

bool install_dlopen_hook() {
    void *sym = dlsym(RTLD_DEFAULT, "__loader_android_dlopen_ext");
    if (sym == nullptr) {
        sym = dlsym(RTLD_DEFAULT, "android_dlopen_ext");
    }
    if (sym == nullptr) {
        LOGW("android_dlopen_ext not found");
        return false;
    }
    void *target = unwrap_b_stub(sym);
    gDlopenHook.target = target;
    std::memcpy(gDlopenHook.orig, target, kJumpSize);

    void *exec = mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (exec == MAP_FAILED) {
        LOGW("mmap trampoline failed");
        return false;
    }
    std::memcpy(exec, gDlopenHook.orig, kJumpSize);
    write_abs_jump(reinterpret_cast<char *>(exec) + kJumpSize,
                   reinterpret_cast<char *>(target) + kJumpSize);
    gOrigDlopenExt = reinterpret_cast<AndroidDlopenExtFn>(exec);

    if (!mprotect_rwx(target, kJumpSize)) {
        LOGW("mprotect dlopen_ext failed");
        return false;
    }
    write_abs_jump(target, reinterpret_cast<void *>(&hooked_android_dlopen_ext));
    __builtin___clear_cache(reinterpret_cast<char *>(target),
                            reinterpret_cast<char *>(target) + kJumpSize);
    LOGI("hooked android_dlopen_ext at %p via %p", target, exec);
    return true;
}
#else
bool install_dlopen_hook() {
    LOGW("bangcle bypass dlopen hook only arm64");
    return false;
}
#endif

// ─── kill / tgkill hook：挡住 DexHelper 的 SIGKILL 自杀（中国/农业） ─────────
// SIGKILL 无法被 signal handler 捕获；中国银行/农业银行在检测到 hook 后会
// kill(getpid(), SIGKILL)。这里在 libc 层吞掉针对本进程的 SIGKILL/SIGTERM。
#if defined(__aarch64__)
using KillFn = int (*)(pid_t, int);
using TgkillFn = int (*)(int, int, int);
static KillFn gOrigKill = nullptr;
static TgkillFn gOrigTgkill = nullptr;
static InlineHook gKillHook;
static InlineHook gTgkillHook;

static bool is_self_kill_target(pid_t pid) {
    if (pid == 0 || pid == -1) {
        return true;
    }
    return pid == getpid();
}

static int hooked_kill(pid_t pid, int sig) {
    if (is_self_kill_target(pid) && (sig == SIGKILL || sig == SIGTERM)) {
        LOGI("blocked self kill(pid=%d, sig=%d)", (int)pid, sig);
        return 0;
    }
    return gOrigKill(pid, sig);
}

static int hooked_tgkill(int tgid, int tid, int sig) {
    if (tgid == static_cast<int>(getpid()) && (sig == SIGKILL || sig == SIGTERM)) {
        LOGI("blocked self tgkill(tgid=%d, tid=%d, sig=%d)", tgid, tid, sig);
        return 0;
    }
    return gOrigTgkill(tgid, tid, sig);
}

static bool install_symbol_hook(const char *name, void *hook_fn, InlineHook *hk, void **orig_out) {
    void *sym = dlsym(RTLD_DEFAULT, name);
    if (!sym) {
        LOGW("%s not found", name);
        return false;
    }
    void *target = unwrap_b_stub(sym);
    hk->target = target;
    std::memcpy(hk->orig, target, kJumpSize);
    void *tramp = mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tramp == MAP_FAILED) {
        LOGW("mmap trampoline for %s failed", name);
        return false;
    }
    std::memcpy(tramp, hk->orig, kJumpSize);
    write_abs_jump(reinterpret_cast<char *>(tramp) + kJumpSize,
                   reinterpret_cast<char *>(target) + kJumpSize);
    *orig_out = tramp;
    if (!mprotect_rwx(target, kJumpSize)) {
        LOGW("mprotect %s failed", name);
        return false;
    }
    write_abs_jump(target, hook_fn);
    __builtin___clear_cache(reinterpret_cast<char *>(target),
                            reinterpret_cast<char *>(target) + kJumpSize);
    LOGI("hooked %s at %p via %p", name, target, tramp);
    return true;
}

static bool install_kill_hooks() {
    bool ok1 = install_symbol_hook("kill", reinterpret_cast<void *>(&hooked_kill),
                                   &gKillHook, reinterpret_cast<void **>(&gOrigKill));
    bool ok2 = install_symbol_hook("tgkill", reinterpret_cast<void *>(&hooked_tgkill),
                                   &gTgkillHook, reinterpret_cast<void **>(&gOrigTgkill));
    return ok1 || ok2;
}
#else
static bool install_kill_hooks() { return false; }
#endif

}  // namespace

static bool cmdline_has(const char *needle) {
    char buf[256];
    std::memset(buf, 0, sizeof(buf));
    int fd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return false;
    for (ssize_t i = 0; i < n; ++i) {
        if (buf[i] == '\0') buf[i] = ' ';
    }
    return std::strstr(buf, needle) != nullptr;
}

extern "C" void youzeng_install_legacy_bypass() {
    std::call_once(gInstallOnce, []() {
        gBypassMode = 1;
        gProcessIsTarget.store(1, std::memory_order_release);
        LOGI("install legacy bangcle/mp bypass");
        install_sigsegv_handler();
        install_dlopen_hook();
        try_patch_dexhelper(nullptr);
        try_patch_mp(nullptr);
    });
}

extern "C" void youzeng_install_bangcle_bypass() {
    // 建行不能走完整 bypass。完整路径不把自毁入口改成 ret，
    // JNI_OnLoad 会跳到未对齐地址，信号是 SIGBUS，SIGSEGV 处理接不住。
    if (cmdline_has("com.chinamworld.main")) {
        youzeng_install_legacy_bypass();
        return;
    }
    std::call_once(gInstallOnce, []() {
        gBypassMode = 2;
        // 标记当前进程是目标进程，确保 Zygote 继承的 handler 不会转发
        gProcessIsTarget.store(1, std::memory_order_release);
        Dl_info self{};
        if (dladdr(reinterpret_cast<void *>(&youzeng_install_bangcle_bypass), &self) &&
            self.dli_fbase != nullptr) {
            gSelfLo = reinterpret_cast<uintptr_t>(self.dli_fbase);
            gSelfHi = gSelfLo + 0x400000;
        }
        void *bridge = dlsym(RTLD_DEFAULT, "art_quick_to_interpreter_bridge");
        if (bridge != nullptr) gQuickToInterp = reinterpret_cast<uintptr_t>(bridge);
        LOGI("install bangcle/mp bypass (resume-v14) self=0x%lx bridge=0x%lx",
             gSelfLo, gQuickToInterp);
        install_sigsegv_handler();  // 主防线：拦截 DexHelper SIGSEGV 自毁
        install_kill_hooks();       // 挡住 SIGKILL 自杀（中国/农业）
        install_dlopen_hook();
        try_patch_dexhelper(nullptr);
        try_patch_mp(nullptr);
    });
}

extern "C" JNIEXPORT void JNICALL
Java_com_youzeng_ccb_CcbNativeBridge_installBangcleBypass(JNIEnv *, jclass) {
    youzeng_install_legacy_bypass();
}

extern "C" JNIEXPORT void JNICALL
Java_com_youzeng_hook_NativeBypassBridge_releaseDexGate(JNIEnv *, jclass) {
    gDexLoading.store(false, std::memory_order_release);
    LOGI("DexHelper load gate released");
}

// 共享入口：供 NativeBypassBridge 使用（工商/中国/农业/广发等复用同一套 bypass）
extern "C" JNIEXPORT void JNICALL
Java_com_youzeng_hook_NativeBypassBridge_install(JNIEnv *, jclass) {
    youzeng_install_bangcle_bypass();
}

__attribute__((constructor))
static void bangcle_ctor() {
    // so 在类加载时就会进来。邮储原来没有这条 native，装上完整 bypass 后
    // SecNeo 的 JNI_OnLoad 被送回 LoadNativeLibrary，x24=0x40，读 [x24,#8] 在 0x48 闪退。
    // 建行只恢复扩展工商模块之前的 isHooked 补丁。工商/中行/农行/广发才装完整 bypass。

    // ── 邮储 / 招行 / 我们自己：直接跳过 ───────────────────────────────────
    if (cmdline_has("com.yitong.mbank.psbc") || cmdline_has("com.yitong.mbankpsbc")
            || cmdline_has("cmb.pb") || cmdline_has("com.youzeng")) {
        return;
    }

    // ── 建行遗留路径 ─────────────────────────────────────────────────────────
    if (cmdline_has("com.chinamworld.main")) {
        youzeng_install_legacy_bypass();
        return;
    }

    // ── 完整 bypass 目标包（工商/中行/农行/广发）────────────────────────────
    if (cmdline_has("com.icbc") || cmdline_has("com.chinamworld.bocmbci")
            || cmdline_has("com.android.bankabc") || cmdline_has("com.cgbchina.xpt")) {
        youzeng_install_bangcle_bypass();
        return;
    }

    // ── 其他进程（包括 Zygote64）：只安装 SIGSEGV handler ───────────────────
    // 目的：通过 fork() 把 handler 注入到目标包进程，使其在 JVM 初始化前（T≈200ms）
    // 就能拦截 DexHelper 定时器线程的自毁 SIGSEGV。
    // handler 内部的 gProcessIsTarget 在 Zygote 中为 -1（未知），
    // 首次触发时 lazily 检查 cmdline：非目标进程直接转发给原始 handler，完全无侵入。
    // 注意：此时 gMainTid 会被设置为 Zygote 主线程 tid（通常 1），
    // 在 fork 出的目标进程里 is_main 始终为 false，非主线程自毁走 SYS_exit(0)，安全。
    install_sigsegv_handler();
}

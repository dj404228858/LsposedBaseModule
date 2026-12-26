#include <dirent.h>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <link.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sched.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>
#include <sys/types.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#ifndef __NR_process_vm_readv
#define __NR_process_vm_readv 270
#endif

#include <android/log.h>

#include <algorithm>
#include <atomic>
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
// 备用信号栈缓冲区（256KB，16 字节对齐）：供 SA_ONSTACK 信号处理器使用。
// 需为全局变量以保证 16 字节对齐（AArch64 要求）。
char gSigAltStackBuf[256 * 1024] __attribute__((aligned(16)));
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
// gDexHelperBiasCache 前移：my_pthread_create 需要在 install_sigsegv_handler 之前用到
static uintptr_t gDexHelperBiasCache = 0;

// 前向声明（定义在文件后段）
static void unhook_pthread_create();
static std::atomic<bool> gDhSigsegvBlocked{false};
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
    // ── 提升工作线程优先级，确保 DEX 解密快速完成 ──────────────────────
    // 背景应用（bgAnr=true）的工作线程默认在小核低优先级运行。
    // DEX 解密是 CPU 密集型任务；DH+0x491cc 在主线程等待工作线程完成，
    // 若工作线程太慢则主线程超 bgAnr(~15s) → Android 终止进程。
    // 用 SCHED_RR + 高优先级，推动调度器把线程放到大核高频运行。
    {
        struct sched_param sp{};
        sp.sched_priority = sched_get_priority_max(SCHED_RR);
        if (pthread_setschedparam(pthread_self(), SCHED_RR, &sp) != 0) {
            // 降级：用 nice(-10) 也能显著提速
            setpriority(PRIO_PROCESS, 0, -10);
        }
    }
    auto *ta = static_cast<DexThreadArg *>(a);
    auto fn  = ta->fn;
    auto arg = ta->arg;
    delete ta;
    return fn(arg);
}

using PthreadCreateFn = int (*)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
static PthreadCreateFn gOrigPthreadCreate = nullptr;

// DexHelper 看门狗线程桩：用于替换 DexHelper 创建的所有后台线程（如 tgkill 定时器）。
// pause() 永久休眠，永不发送 SIGKILL。
static void* dh_watchdog_stub(void* /*arg*/) {
    // 阻止 DexHelper 看门狗线程执行，永久 pause（等待不会到来的信号）。
    // 这样 DexHelper 的 tgkill 定时器永不触发。
    for (;;) {
        pause();  // async-signal-safe sleep
    }
    return nullptr;
}

static int my_pthread_create(pthread_t *thr, const pthread_attr_t *attr,
                              void *(*fn)(void *), void *arg) {
    uintptr_t dh = gDexHelperBiasCache;
    uintptr_t fn_addr = reinterpret_cast<uintptr_t>(fn);
    bool fn_in_dh = (dh && fn_addr >= dh && fn_addr < dh + 0x200000UL);

    if (fn_in_dh) {
        // DexHelper 创建的后台线程（通常是看门狗 / tgkill 定时器）→ 替换为永眠桩
        LOGI("DexHelper pthread_create(fn=DH+0x%lx) → BLOCKED (watchdog stub)", fn_addr - dh);
        return gOrigPthreadCreate(thr, attr, dh_watchdog_stub, nullptr);
    }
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
static struct sigaction gOldSigabrt;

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
// LoadNativeLibrary prologue 里 "ADD x29, SP, #N" 的 N，用于在 SIGILL in SCO 后修正 SP。
// SP_correct = x29_at_sigill - gLNLSPFromX29Offset
// 0 = 未扫到（用旧的兜底逻辑）
static volatile uint32_t gLNLSPFromX29Offset = 0;
static uintptr_t gSelfLo = 0;
static uintptr_t gSelfHi = 0;
static uintptr_t gQuickToInterp = 0;
// gDexHelperBiasCache 已前移到 pthread hook 处
// ART crash skip 计数，防止无限循环（每个线程独立）
static thread_local int gArtSkipCount = 0;

// AUTIASP 在 DexHelper fgets 链里触发时的上下文快照（供 SIGSEGV handler 兜底）
static volatile bool gAutiaspFiredInDH = false;   // AUTIASP 在 DexHelper maps scan 触发
static volatile uintptr_t gAutiaspSP   = 0;       // __sread epilogue 时的 SP
static volatile int gDhProbeForwardCount = 0;     // SIGSEGV probe 已转发次数（允许多轮转发）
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
                // 顺便扫 LoadNativeLibrary 的 prologue，找 "ADD x29, SP, #N" 缓存 N
                // 以便 SIGILL in SCO 后按 x29 - N 修正 SP（而非硬编码 0xe0）
                // 向后最多扫 4096 条指令找 PACIASP（函数起始），再向前找 ADD x29,SP,#N
                if (gLNLSPFromX29Offset == 0) {
                    for (int d = 1; d <= 4096; d++) {
                        uintptr_t addr = call_at - static_cast<uintptr_t>(d) * 4;
                        if (addr < 0x10000) break;
                        uint32_t ins = 0;
                        if (!safe_read_bytes(addr, &ins, sizeof(ins))) break;
                        if (ins != 0xD503233Fu) continue;  // PACIASP
                        // 找到函数起始，向前扫 ADD x29, SP, #N
                        for (int f = 1; f < 128; f++) {
                            uint32_t ainst = 0;
                            if (!safe_read_bytes(addr + static_cast<uintptr_t>(f) * 4, &ainst, sizeof(ainst))) break;
                            // ADD x29, SP, #imm12 (shift=0): (ainst & 0xFFC003FF) == 0x910003FD
                            if ((ainst & 0xFFC003FFu) == 0x910003FDu) {
                                uint32_t imm12 = (ainst >> 10) & 0xFFFu;
                                gLNLSPFromX29Offset = imm12;
                                LOGI("refill: LNL SP offset from x29 = 0x%x (d=%d f=%d)", imm12, d, f);
                                break;
                            }
                        }
                        break;
                    }
                }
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
    // LoadNativeLibrary 的序言是 sub sp,#N; add x29,sp,#M。
    // 自毁函数自己的序言解析会把 SP 算偏，这里按 gLNLSPFromX29Offset（动态扫 prologue 得到的 M）
    // 或兜底 0xe0 对齐。
    // 注意：gLNLSPFromX29Offset 可能在首次 refill 时才被设置，需在 refill 后重新应用。
    {
        uint32_t lnl_off = gLNLSPFromX29Offset;
        uint32_t use_off = (lnl_off > 0 && lnl_off < 0x1000) ? lnl_off : 0xe0u;
        if (jni_onload && fp > use_off) {
            sp = fp - use_off;
            refill_jni_onload_regs(uc, lr, sp, fp);
            // refill 内部可能首次扫到了 gLNLSPFromX29Offset，重新读并修正 SP
            uint32_t post_off = gLNLSPFromX29Offset;
            if (post_off > 0 && post_off < 0x1000 && post_off != use_off && fp > post_off) {
                sp = fp - post_off;
                uc->uc_mcontext.sp = sp;
                LOGI("try_resume: SP re-corrected fp=0x%lx N=0x%x->0x%x sp=0x%lx",
                     static_cast<unsigned long>(fp), use_off, post_off,
                     static_cast<unsigned long>(sp));
            }
        }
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
        // 匹配：LDP → ADD → RET（无 PAC）
        if (c == 0xD65F03C0u) {
            uc->uc_mcontext.pc = at;
            uc->uc_mcontext.regs[0] = 1;
            LOGI("LoadNativeLibrary epilogue: pc=0x%lx frame=0x%x add=0x%x", at, frame, imm);
            return true;
        }
        // 匹配：LDP → ADD → AUTIASP → RET（有 PAC 验证）
        // AUTIASP = 0xD50323BF。跳到 LDP，执行完后 AUTIASP 会触发 SIGILL ILL_ILLOPN，
        // 由上方的 AUTIASP fallback handler 接住并 strip PAC 继续。
        if (c == 0xD50323BFu) {
            uint32_t d = 0;
            if (safe_read_bytes(at + 12, &d, sizeof(d)) && d == 0xD65F03C0u) {
                uc->uc_mcontext.pc = at;
                uc->uc_mcontext.regs[0] = 1;
                LOGI("LoadNativeLibrary epilogue (w/AUTIASP): pc=0x%lx frame=0x%x add=0x%x", at, frame, imm);
                return true;
            }
        }
    }
    return false;
}

// ─── DexHelper GOT 劫持 ────────────────────────────────────────────────────────
// DexHelper 通过自己 PLT 里的 abort/kill/_exit/exit/syscall/sigaction 自杀。
// 以下 ELF 偏移来自 com.cgbchina.xpt libDexHelper.so 实测分析。
// LOAD1 (-rw-) 无需 mprotect，直接写 GOT 即可。
static constexpr uintptr_t kDHGotAbort     = 0xe9da8UL;
static constexpr uintptr_t kDHGotExitU     = 0xe9e50UL;  // _exit
static constexpr uintptr_t kDHGotSyscall   = 0xea560UL;
static constexpr uintptr_t kDHGotSigaction = 0xea5a8UL;
static constexpr uintptr_t kDHGotKill      = 0xea858UL;
static constexpr uintptr_t kDHGotExit      = 0xea898UL;  // exit
static constexpr uintptr_t kDHGotFork      = 0xea288UL;  // fork → 阻止子进程看门狗
static constexpr uintptr_t kDHGotSignal    = 0xe9d80UL;  // signal → 防止重置 handler
static constexpr uintptr_t kDHGotExecl     = 0xea9b0UL;  // execl → 阻止 exec 类攻击

// 对 DexHelper 来说 "死亡 syscall" 是 SYS_tgkill/SYS_kill 带 SIGABRT/SIGKILL，
// 以及 SYS_exit / SYS_exit_group。
#include <sys/syscall.h>

static pid_t dh_hooked_fork() {
    LOGI("DexHelper fork() intercepted -> blocked (return -1)");
    errno = EPERM;
    return -1;  // 阻止子进程看门狗
}
static sighandler_t dh_hooked_signal(int sig, sighandler_t handler) {
    const char *signame = (sig == SIGILL ? "SIGILL" : sig == SIGSEGV ? "SIGSEGV" :
                           sig == SIGBUS ? "SIGBUS" : sig == SIGABRT ? "SIGABRT" :
                           sig == SIGKILL ? "SIGKILL" : "?");
    uintptr_t h = reinterpret_cast<uintptr_t>(handler);
    LOGI("DexHelper signal(%s/%d, 0x%lx) intercepted", signame, sig, h);
    if (sig == SIGABRT && (handler == SIG_DFL || handler == SIG_IGN)) {
        LOGI("DexHelper signal(SIGABRT, SIG_DFL/IGN) intercepted -> blocked");
        return SIG_DFL;
    }
    // 阻止 DexHelper 覆盖我们的 SIGILL handler。
    // DexHelper 通过 tgkill(self, self, SIGILL) 自杀，不依赖自己的 SIGILL handler。
    // 阻止 DexHelper 覆盖 handler，并由 kill/tgkill/seccomp 拦截最终的 SIGILL 发送。
    if (sig == SIGILL) {
        LOGI("DexHelper signal(SIGILL, 0x%lx) blocked → keep our AUTIASP handler", h);
        return SIG_DFL;
    }
    return ::signal(sig, handler);
}
static int dh_hooked_execl(const char* path, const char* arg0, ...) {
    LOGI("DexHelper execl(%s) intercepted -> blocked", path ? path : "null");
    errno = EPERM;
    return -1;
}
static void dh_hooked_abort() {
    // Read caller LR — with GOT hook the PLT uses BR (not BL), so LR is still DexHelper's return addr
    uintptr_t lr = reinterpret_cast<uintptr_t>(__builtin_return_address(0));
    uintptr_t dh_bias = gDexHelperBiasCache;
    if (dh_bias == 0) dh_bias = so_bias(kDexHelperSo);
    LOGI("DexHelper abort() intercepted -> blocked  LR=DH+0x%lx",
         (dh_bias ? lr - dh_bias : 0UL));

    // Patch LR target (the "continuation kill" function DexHelper jumps to after abort returns)
    // LR points at a full function that does JNI Activity.finish() / kill.
    // Replace its first instruction with RET so it immediately returns harmlessly.
    if (dh_bias != 0 && lr != 0 && lr > dh_bias && lr < dh_bias + 0x200000UL) {
        uintptr_t cont_off = lr - dh_bias;
        uintptr_t patch_page = lr & ~0xFFFUL;
        if (::mprotect(reinterpret_cast<void*>(patch_page), 0x1000, PROT_READ | PROT_WRITE) == 0) {
            uint32_t* insn = reinterpret_cast<uint32_t*>(lr);
            if (*insn != 0xd65f03c0u) {   // not already RET
                uint32_t old = *insn;
                *insn = 0xd65f03c0u;       // RET
                __builtin___clear_cache(reinterpret_cast<char*>(lr),
                                        reinterpret_cast<char*>(lr + 4));
                LOGI("DH+0x%lx (abort-cont kill) patched → RET  (old=0x%08x)", cont_off, old);
            } else {
                LOGI("DH+0x%lx already RET", cont_off);
            }
            ::mprotect(reinterpret_cast<void*>(patch_page), 0x1000, PROT_READ | PROT_EXEC);
        } else {
            LOGI("DH+0x%lx mprotect FAILED errno=%d", cont_off, errno);
        }
    }
}
// __stack_chk_fail：DexHelper 故意破坏栈 canary，让函数 epilogue 触发 __stack_chk_fail。
// 拦截后直接 RET 返回，避免 abort/pthread_exit 导致主线程死亡。
//
// AArch64 编译器通常把 fail 路径布局在 success epilogue 之前：
//   B.EQ .success_epilogue    ; 如果 canary 匹配
//   BL   __stack_chk_fail     ; 如果不匹配（noreturn）
//   .success_epilogue:        ; <- __stack_chk_fail 返回后落到这里
//   LDP  X29, X30, [SP]
//   ADD  SP, SP, #N
//   RET
//
// 所以让 __stack_chk_fail 返回（通过 asm ret），DexHelper 函数照样正常 epilogue。
// naked + ret：DexHelper BLR X8 时 LR = DexHelper epilogue，
// ret 直接跳到那里，SP 不动，让 DexHelper 函数正常 epilogue 返回。
// 不能加 LOGI（会改 LR），也不能用 pthread_exit（杀主线程）。
__attribute__((naked)) static void dh_hooked_stack_chk_fail() {
    asm volatile("ret");
}
static void dh_hooked_exit_u(int code) {
    LOGI("DexHelper _exit(%d) intercepted -> blocked", code);
}
static void dh_hooked_exit(int code) {
    LOGI("DexHelper exit(%d) intercepted -> blocked", code);
}
static int dh_hooked_kill(pid_t pid, int sig) {
    if ((pid == 0 || pid == ::getpid()) &&
        (sig == SIGKILL || sig == SIGTERM || sig == SIGABRT || sig == SIGILL)) {
        LOGI("DexHelper kill(%d, sig=%d) intercepted -> blocked", (int)pid, sig);
        return 0;
    }
    return ::kill(pid, sig);
}
// malloc 劫持：在 DexHelper 的 GOT 里替换 malloc，用于追踪调用来源
// 注意：只在 DexHelper 的 GOT 范围内替换，不影响全局 malloc
static void* dh_hooked_malloc(size_t size) {
    // 读调用方 LR（x30）以记录 DexHelper 侧 callsite
    uintptr_t caller = 0;
#if defined(__aarch64__)
    asm volatile("mov %0, x30" : "=r"(caller));
#endif
    // 不要在此 LOG - malloc 在 DH 初始化期间调用频繁，会增加额外延迟
    (void)caller;
    return ::malloc(size);
}
// ── 过滤 /proc/self/maps 生成 memfd ─────────────────────────────────────
// 策略：白名单 - 只保留 system/apex/vendor/app自身 路径的行；
// 其他所有带文件路径的行（如 lsposed/zygisk/frida 等注入库）均过滤掉。
// 比关键词黑名单更健壮，不受检测库改名影响。

// 判断 maps 一行的 path 字段是否允许通过
// /proc/self/maps 格式: "address perms offset dev inode   path"
static bool maps_line_should_pass(const char *line, const char *app_pkg) {
    // 找到 path 字段（第 6 个字段，inode 之后）
    const char *p = line;
    int fields = 0;
    while (*p && *p != '\n') {
        while (*p == ' ') ++p;      // 跳过前置空格
        if (!*p || *p == '\n') break;
        ++fields;
        while (*p && *p != ' ' && *p != '\n') ++p;  // 跳过字段内容
        if (fields == 5) break;
    }
    while (*p == ' ') ++p;          // 跳过 inode 后的空格到 path
    if (!*p || *p == '\n' || *p == '\r') return true;  // 无 path（匿名）→ 保留
    if (*p == '[') return true;      // [heap]/[stack]/[vdso] → 保留
    if (*p == '/') {
        // 白名单：只允许系统和 App 自身路径
        if (strncmp(p, "/system/", 8) == 0)       return true;
        if (strncmp(p, "/apex/", 6) == 0)         return true;
        if (strncmp(p, "/dev/", 5) == 0)          return true;
        if (strncmp(p, "/proc/", 6) == 0)         return true;
        if (strncmp(p, "/vendor/", 8) == 0)       return true;
        if (strncmp(p, "/odm/", 5) == 0)          return true;
        if (strncmp(p, "/product/", 9) == 0)      return true;
        if (strncmp(p, "/system_ext/", 12) == 0)  return true;
        if (strncmp(p, "/linkerconfig/", 14) == 0) return true;
        if (strncmp(p, "/mnt/", 5) == 0)          return true;
        if (strncmp(p, "/data/dalvik-cache/", 19) == 0) return true;
        // App 自身路径（包含包名）
        if (app_pkg && strstr(p, app_pkg)) return true;
        // 通用 Android 平台库
        if (strstr(p, "com.android.")) return true;
        // 过滤掉所有其他 /data/... 路径（包含注入库）
        return false;
    }
    return true;  // 其他（非 / 开头）→ 保留
}

// 缓存已过滤的 maps 内容（memfd），避免重复读取 /proc/maps
// DH 在初始化期间多次 open /proc/self/maps，每次都读整个 maps 文件代价较大。
// 策略：首次过滤后把 memfd 大小（字节数）和 fd 存下来，后续调用只做 dup + lseek。
static std::atomic<int>  s_cached_maps_mfd{-1};
static std::atomic<off_t> s_cached_maps_size{0};

static FILE* make_filtered_maps_fd(const char *orig_path) {
    // 尝试复用缓存（同一进程生命周期内 maps 内容基本稳定）
    int cached = s_cached_maps_mfd.load(std::memory_order_acquire);
    if (cached >= 0) {
        int fd2 = ::dup(cached);
        if (fd2 >= 0) {
            ::lseek(fd2, 0, SEEK_SET);
            FILE *f = ::fdopen(fd2, "r");
            if (f) return f;
            ::close(fd2);
        }
        // dup 失败时降级重新过滤
    }

    FILE *orig = ::fopen(orig_path, "r");
    if (!orig) {
        LOGW("make_filtered_maps: cannot open %s: %s", orig_path, strerror(errno));
        return nullptr;
    }
    int mfd = (int)syscall(__NR_memfd_create, "filtered_maps", 0 /*flags*/);
    if (mfd < 0) {
        ::fclose(orig);
        LOGW("make_filtered_maps: memfd_create failed: %s", strerror(errno));
        return nullptr;
    }
    // 获取本包名用于白名单
    static char s_pkg[128] = {};
    if (s_pkg[0] == '\0') {
        FILE *cmd = ::fopen("/proc/self/cmdline", "r");
        if (cmd) {
            if (::fgets(s_pkg, sizeof(s_pkg), cmd)) {
                // cmdline 以 \0 分隔字段，取第一个字段
                for (char *c = s_pkg; *c; ++c) if (*c == ':') { *c = '\0'; break; }
            }
            ::fclose(cmd);
        }
    }
    char line[2048];
    int pass_cnt = 0, block_cnt = 0;
    while (::fgets(line, sizeof(line), orig)) {
        if (maps_line_should_pass(line, s_pkg)) {
            ::write(mfd, line, strlen(line));
            ++pass_cnt;
        } else {
            ++block_cnt;
        }
    }
    ::fclose(orig);
    LOGI("make_filtered_maps: pass=%d block=%d for %s", pass_cnt, block_cnt, orig_path);
    off_t sz = ::lseek(mfd, 0, SEEK_CUR);
    ::lseek(mfd, 0, SEEK_SET);

    // 缓存首次过滤结果（CAS 保证只设一次）
    int expected = -1;
    if (s_cached_maps_mfd.compare_exchange_strong(expected, mfd, std::memory_order_release)) {
        s_cached_maps_size.store(sz, std::memory_order_relaxed);
        // mfd 现在由 cache 持有；返回 dup'd fd 给调用者
        int fd2 = ::dup(mfd);
        if (fd2 >= 0) {
            ::lseek(fd2, 0, SEEK_SET);
            FILE *f = ::fdopen(fd2, "r");
            if (f) return f;
            ::close(fd2);
        }
        // dup 失败则直接返回原 mfd
        FILE *f = ::fdopen(mfd, "r");
        if (!f) ::close(mfd);
        return f;
    } else {
        // 另一个调用已先设缓存；使用我们刚建好的 mfd 返回，不设缓存
        FILE *f = ::fdopen(mfd, "r");
        if (!f) ::close(mfd);
        return f;
    }
}

// openat 劫持：追踪 DexHelper 打开的文件
static int dh_hooked_openat(int dirfd, const char *path, int flags, int mode) {
    uintptr_t caller = 0;
#if defined(__aarch64__)
    asm volatile("mov %0, x30" : "=r"(caller));
#endif
    uintptr_t dh = gDexHelperBiasCache;
    bool in_dh = (dh && caller >= dh && caller < dh + 0x200000UL);
    if (path) {
        LOGI("DH openat(path=%.64s) caller=%s+0x%lx",
             path, in_dh ? "DH" : "?",
             in_dh ? (caller - dh) : caller);
    }
    return ::openat(dirfd, path, flags, mode);
}
// fopen 劫持：追踪 DexHelper fopen，并对 /proc/self/maps 返回过滤版本
static FILE* dh_hooked_fopen(const char *path, const char *mode) {
    uintptr_t caller = 0;
#if defined(__aarch64__)
    asm volatile("mov %0, x30" : "=r"(caller));
#endif
    uintptr_t dh = gDexHelperBiasCache;
    bool in_dh = (dh && caller >= dh && caller < dh + 0x200000UL);
    if (path) {
        bool is_proc_maps = (strstr(path, "/proc/") != nullptr) &&
                            strstr(path, "maps") != nullptr;
        if (is_proc_maps) {
            uintptr_t caller_off = in_dh ? (caller - dh) : caller;
            LOGI("DH fopen(path=%s) → filtered caller=%s+0x%lx",
                 path, in_dh ? "DH" : "?", caller_off);
            // 当 DH+0xa6c4c 调用时，log 附近代码以分析 AUTIASP 后的行为
            if (in_dh && caller_off >= 0xa6c00 && caller_off <= 0xa6d00) {
                static std::atomic<bool> dumped{false};
                if (!dumped.exchange(true)) {
                    // Log 32 instructions starting at the caller's function start area
                    uintptr_t dump_start = dh + 0xa6b00;
                    for (int i = 0; i < 48; i++) {
                        uint32_t insn = *reinterpret_cast<uint32_t*>(dump_start + i * 4);
                        LOGI("DH[0x%lx+%d] = 0x%08x", caller_off, i*4 - (int)(caller_off - 0xa6b00), insn);
                    }
                    // Also dump to /data/data/com.cgbchina.xpt/ (app's own storage)
                    int fd2 = static_cast<int>(syscall(SYS_openat, AT_FDCWD,
                        "/data/data/com.cgbchina.xpt/dh_a6c.bin", O_WRONLY|O_CREAT|O_TRUNC, 0666));
                    if (fd2 < 0) {
                        fd2 = static_cast<int>(syscall(SYS_openat, AT_FDCWD,
                            "/sdcard/Download/dh_a6c.bin", O_WRONLY|O_CREAT|O_TRUNC, 0666));
                    }
                    if (fd2 >= 0) {
                        uintptr_t dump_end = dh + 0xa7400;
                        ::write(fd2, reinterpret_cast<const void*>(dump_start), dump_end - dump_start);
                        ::close(fd2);
                        LOGI("DH code dump 0xa6b00-0xa7400 → fd ok");
                    } else {
                        LOGI("DH code dump failed: errno=%d", errno);
                    }
                }
            }
            FILE *filtered = make_filtered_maps_fd(path);
            if (filtered) return filtered;
            // fallback：让 DexHelper 读真实 maps（不理想但不会 ENOENT）
        } else {
            LOGI("DH fopen(path=%.64s) caller=%s+0x%lx",
                 path, in_dh ? "DH" : "?",
                 in_dh ? (caller - dh) : caller);
            // 对 DexHelper 访问 *.so（尤其 libc.so）返回 NULL：
            // DexHelper 会加载 libc.so 到 mprotect(EXEC) 的 buffer 里做 shadow-call，
            // 以此绕过 GOT hook 直接调用真实函数。阻断 fopen 可让整段分析跳过。
            if (in_dh && path &&
                (strstr(path, "libc.so") != nullptr ||
                 strstr(path, "libdvm.so") != nullptr ||
                 strstr(path, "libart.so") != nullptr)) {
                LOGI("DH fopen(%.64s) → NULL (block SO analysis)", path);
                return nullptr;
            }
        }
    }
    return ::fopen(path, mode);
}

// ── DexHelper 检测绕过：拦截所有文件 I/O 函数 ──────────────────────────────
// DexHelper 检测机制：SP 被破坏后，调用文件 I/O（fgets/fread/fscanf/getline），
// 内部会调用 __sread，其 epilogue 执行 AUTIASP 时因 SP 变更而失败 → SIGILL。
// 在未 hook 的设备上：SIGILL → 进程崩溃（DexHelper 把这当作"正常"）。
// 在被 hook 的设备上：我们 patch AUTIASP → 函数正常返回 → DexHelper 检测到我们。
// 修复：直接在 GOT 层面拦截所有文件 I/O 函数，当调用者在 DexHelper 内时返回"失败"值。
// 这样 DexHelper 在无需 AUTIASP 触发的情况下就得到了"未 hook"的结果。

using FgetsFn    = char*(*)(char*, int, FILE*);
using FreadFn    = size_t(*)(void*, size_t, size_t, FILE*);
using FopenFn    = FILE*(*)(const char*, const char*);
using MallocFn   = void*(*)(size_t);
using OpenatFn   = int(*)(int, const char*, int, ...);
// 预缓存 libc 函数地址（Zygote 阶段预解析后通过 fork 继承到子进程）
static void*     gPreCacheMalloc  = nullptr;
static void*     gPreCacheFopen   = nullptr;
static void*     gPreCacheOpenat  = nullptr;
static void*     gPreCacheFgtsCk  = nullptr;  // __fgets_chk
static void*     gPreCacheFrdCk   = nullptr;  // __fread_chk
using FscanfFn   = int(*)(FILE*, const char*, ...);
using GetlineFn  = ssize_t(*)(char**, size_t*, FILE*);

static FgetsFn   gOrigFgets   = nullptr;
static FreadFn   gOrigFread   = nullptr;

// 通用：判断调用者是否在 DexHelper 范围内，并记录
static bool is_dh_caller(uintptr_t caller, uintptr_t *off_out) {
    uintptr_t dh = gDexHelperBiasCache;
    if (dh && caller >= dh && caller < dh + 0x200000UL) {
        if (off_out) *off_out = caller - dh;
        return true;
    }
    return false;
}

static char* dh_hooked_fgets(char* s, int size, FILE* stream) {
    uintptr_t caller = 0;
#if defined(__aarch64__)
    asm volatile("mov %0, x30" : "=r"(caller));
#endif
    // 用 XPACI X9（scratch 寄存器）剥离 PAC bits，不干扰函数参数寄存器
    {
        uintptr_t stripped;
        asm volatile(
            "mov x9, %1\n"
            ".inst 0xDAC143E9\n"   // XPACI X9
            "mov %0, x9\n"
            : "=r"(stripped)
            : "r"(caller)
            : "x9"
        );
        caller = stripped;
    }
    caller = untag_ptr(caller);
    // 注意：不要在此处加 LOGI，DH 会调用 fgets 数千次读取 /proc/maps，
    // 每次 LOGI (~90μs) × 11000次 = ~1秒额外开销，直接导致 ANR。
    uintptr_t off = 0;
    if (is_dh_caller(caller, &off)) {
        // 以前返回 NULL 以防止 SP 中毒检测，但实测 DH 不做 SP 中毒。
        // 返回 NULL 导致 DH maps 扫描得不到数据，不设置 continuation handler (DH+0xF2FB0)，
        // 进而 probe handler 走 "fail" 路径安装 SIG_DFL 杀进程。
        // 修复：让 DH 实际读取过滤后的 maps（fopen 已替换为 memfd），
        // DH 扫描到干净数据，会设置正确的 continuation handler。
        FgetsFn fn = gOrigFgets;
        if (!fn) { fn = reinterpret_cast<FgetsFn>(::dlsym(RTLD_DEFAULT, "fgets")); gOrigFgets = fn; }
        return fn ? fn(s, size, stream) : nullptr;
    }
    FgetsFn fn = gOrigFgets;
    if (!fn) { fn = reinterpret_cast<FgetsFn>(::dlsym(RTLD_DEFAULT, "fgets")); gOrigFgets = fn; }
    return fn ? fn(s, size, stream) : nullptr;
}

static size_t dh_hooked_fread(void* ptr, size_t sz, size_t nmemb, FILE* stream) {
    uintptr_t caller = 0;
#if defined(__aarch64__)
    asm volatile("mov %0, x30" : "=r"(caller));
#endif
    caller = untag_ptr(caller);
    uintptr_t off = 0;
    // 策略：
    //   - /proc/self/maps 的 FILE* 已由 dh_hooked_fopen 替换为过滤后的 memfd FILE*，
    //     让真实 fread 读取过滤内容即可。
    //   - 对 libc.so 等大文件（nmemb > 100000）：返回 nmemb（表面上读取成功）但把
    //     buffer 清零。这样 ELF magic 是 \x00\x00\x00\x00（无效），DexHelper 无法解析，
    //     跳过 GOT 完整性检查，不会检测到我们的 GOT hook。
    //   - 对小 fread（maps 内容读取），传给真实 fread 处理（读到过滤内容）。
    if (is_dh_caller(caller, &off)) {
        size_t total_bytes = sz * nmemb;
        if (total_bytes > 100000UL && ptr != nullptr) {
            // 大文件（libc.so 等）：清零 buffer，返回成功（nmemb）让 DexHelper 以为读到了
            // 但 ELF magic 是全零 → 解析失败 → 跳过 GOT 检查
            // 注意：不要加 LOGI，fread 调用很频繁（数万次）会造成 ANR
            ::memset(ptr, 0, total_bytes);
            return nmemb;
        }
        // 小 fread（maps 内容读取）：直接 passthrough，不加 LOGI（性能关键路径）
    }
    FreadFn fn = gOrigFread;
    if (!fn) { fn = reinterpret_cast<FreadFn>(::dlsym(RTLD_DEFAULT, "fread")); gOrigFread = fn; }
    return fn ? fn(ptr, sz, nmemb, stream) : 0;
}

// syscall 劫持：拦截针对自身的 kill/tgkill/exit 系统调用
static long dh_hooked_syscall(long nr, long a1, long a2, long a3,
                               long a4, long a5, long a6) {
    pid_t self = ::getpid();
    if (nr == __NR_tgkill) {
        int sig = (int)a3;
        if ((pid_t)a1 == self &&
            (sig == SIGKILL || sig == SIGTERM || sig == SIGABRT || sig == SIGILL)) {
            LOGI("DexHelper syscall(tgkill, %ld, %ld, sig=%d) blocked", a1, a2, sig);
            return 0;
        }
    } else if (nr == __NR_kill) {
        int sig = (int)a2;
        if (((pid_t)a1 == 0 || (pid_t)a1 == self) &&
            (sig == SIGKILL || sig == SIGTERM || sig == SIGABRT || sig == SIGILL)) {
            LOGI("DexHelper syscall(kill, %ld, sig=%d) blocked", a1, sig);
            return 0;
        }
    } else if (nr == __NR_exit || nr == __NR_exit_group) {
        LOGI("DexHelper syscall(exit%s, %ld) blocked",
             nr == __NR_exit_group ? "_group" : "", a1);
        return 0;
    }
    return ::syscall(nr, a1, a2, a3, a4, a5, a6);
}
// sigaction 劫持：防止 DexHelper 把我们的信号 handler 替换成 SIG_DFL
// 额外：拦截 DexHelper 注册 SIGSEGV/SIGBUS/SIGILL 时，把 handler 存档但不安装，
// 保持我们自己的 handler 在内核侧生效，防止 DexHelper 通过自触发 SIGSEGV 执行 JNI kill。
// gDhSigsegvBlocked 已前移到 pthread hook 处
static struct sigaction gDhOwnSigsegv;   // DexHelper 要安装的 SIGSEGV handler（备用，不实际安装）

// 前向声明：sigaction 钩子内需要 re-assert 我们的 handler
static void dexhelper_sigsegv_handler(int sig, siginfo_t *info, void *uctx);

static int dh_hooked_sigaction(int sig, const struct sigaction* act,
                                struct sigaction* oldact) {
    if (act) {
        const char *signame = (sig == SIGILL ? "SIGILL" : sig == SIGSEGV ? "SIGSEGV" : sig == SIGBUS ? "SIGBUS" : sig == SIGABRT ? "SIGABRT" : "?");
        uintptr_t handler_addr = (act->sa_flags & SA_SIGINFO) ?
            reinterpret_cast<uintptr_t>(act->sa_sigaction) :
            reinterpret_cast<uintptr_t>(act->sa_handler);
        uintptr_t dh = gDexHelperBiasCache;
        bool in_dh = (dh && handler_addr >= dh && handler_addr < dh + 0x200000UL);
        LOGI("DexHelper sigaction(sig=%s/%d, handler=%s+0x%lx, flags=0x%x)",
             signame, sig,
             in_dh ? "DH" : "?",
             in_dh ? (handler_addr - dh) : handler_addr,
             act->sa_flags);
    }
    // 阻止 SIGABRT 重置成 SIG_DFL
    if (sig == SIGABRT && act && (act->sa_handler == SIG_DFL || act->sa_handler == SIG_IGN)) {
        LOGI("DexHelper sigaction(SIGABRT, SIG_DFL/IGN) blocked");
        if (oldact) ::sigaction(sig, nullptr, oldact);
        return 0;
    }
    // ── 存档 DexHelper 的 SIGSEGV handler（但允许安装，让 DexHelper 认为正常） ───
    // DexHelper 注册 SIGSEGV handler(DH+0x47e08)。
    // 策略：允许正常安装（让 DexHelper 通过自检）；通过 Java Activity.finish() 钩子
    // 在 DexHelper 的 JNI-kill 路径上拦截（DexHelper handler 调用 Activity.finish()）。
    // gDhSigsegvBlocked 仍然设置为 true 以在 SIGSEGV handler 中启用 null-kill 拦截。
    if ((sig == SIGSEGV || sig == SIGBUS) && act) {
        uintptr_t handler_addr = (act->sa_flags & SA_SIGINFO) ?
            reinterpret_cast<uintptr_t>(act->sa_sigaction) :
            reinterpret_cast<uintptr_t>(act->sa_handler);
        uintptr_t dh = gDexHelperBiasCache;
        bool in_dh = (dh && handler_addr >= dh && handler_addr < dh + 0x200000UL);
        if (in_dh && sig == SIGSEGV) {
            gDhSigsegvBlocked.store(true, std::memory_order_release);
            gDhOwnSigsegv = *act;
            LOGI("DexHelper sigaction(SIGSEGV, DH+0x%lx) → let install, then re-assert ours",
                 handler_addr - dh);
            // 允许 DexHelper 安装其 SIGSEGV handler（否则 DexHelper 感觉异常）
            int ret = ::sigaction(sig, act, oldact);
            // 伪造 oldact：让 DexHelper 看到 SIG_DFL（而不是我们的 hook handler），
            // 避免 DexHelper 通过检查 oldact 的地址来探测 Xposed。
            if (oldact) {
                struct sigaction fake_old{};
                fake_old.sa_handler = SIG_DFL;
                fake_old.sa_flags   = 0;
                sigemptyset(&fake_old.sa_mask);
                *oldact = fake_old;
                LOGI("DexHelper sigaction(SIGSEGV) oldact spoofed → SIG_DFL");
            }
            // 立刻把我们的 handler 覆盖回来，确保下次 SIGSEGV 触发时是我们接手
            struct sigaction our_sa{};
            our_sa.sa_sigaction = dexhelper_sigsegv_handler;
            our_sa.sa_flags     = SA_SIGINFO | SA_ONSTACK;
            sigemptyset(&our_sa.sa_mask);
            ::sigaction(SIGSEGV, &our_sa, nullptr);
            LOGI("DexHelper sigaction(SIGSEGV) → our handler re-asserted");
            return ret;
        }
    }
    return ::sigaction(sig, act, oldact);
}

static void patch_dexhelper_got(uintptr_t dh_base) {
    static std::atomic<bool> done{false};
    if (done.exchange(true)) return;

    LOGI("DexHelper GOT patch: base=0x%lx", dh_base);

    // GOT 在 LOAD1 (-rw-)，通常无需 mprotect；但防御性地确保可写
    static const uintptr_t kGotOffsets[] = {
        kDHGotAbort, kDHGotExitU, kDHGotExit, kDHGotKill,
        kDHGotSyscall, kDHGotSigaction,
        kDHGotFork, kDHGotSignal, kDHGotExecl,
    };
    static const uintptr_t kFnPtrs[] = {
        (uintptr_t)&dh_hooked_abort,
        (uintptr_t)&dh_hooked_exit_u,
        (uintptr_t)&dh_hooked_exit,
        (uintptr_t)&dh_hooked_kill,
        (uintptr_t)&dh_hooked_syscall,
        (uintptr_t)&dh_hooked_sigaction,
        (uintptr_t)&dh_hooked_fork,
        (uintptr_t)&dh_hooked_signal,
        (uintptr_t)&dh_hooked_execl,
    };
    static const char* kNames[] = {
        "abort", "_exit", "exit", "kill", "syscall", "sigaction",
        "fork", "signal", "execl",
    };
    int patched = 0;
    for (int i = 0; i < 9; i++) {
        auto* p = reinterpret_cast<uintptr_t*>(dh_base + kGotOffsets[i]);
        // 确保页面可写
        uintptr_t page = reinterpret_cast<uintptr_t>(p) & ~(uintptr_t)0xFFF;
        ::mprotect(reinterpret_cast<void*>(page), 0x2000, PROT_READ | PROT_WRITE);
        uintptr_t old_val = *p;
        *p = kFnPtrs[i];
        LOGI("  DH GOT[%s] 0x%lx: 0x%lx -> 0x%lx", kNames[i],
             kGotOffsets[i], old_val, kFnPtrs[i]);
        patched++;
    }
    // ── 动态扫描并替换 __stack_chk_fail ──────────────────────────────────────
    // DexHelper 故意破坏栈 canary，让 __stack_chk_fail 在函数 epilogue 被调用来自杀。
    // 我们不知道其固定 GOT offset，改为扫描 DexHelper 整个 GOT 区域（已知 ~0xE6240–0xEB400）。
    // 找到 real___stack_chk_fail / __stack_chk_guard 的地址并替换为我们的 no-op 版本。
    //
    // 注意：某些 Android 版本的 libc 把 __stack_chk_fail 放在不同地址，
    // 或 DexHelper 通过 PLT trampoline 调用，导致地址不一致。
    // 因此：同时查找 __stack_chk_fail 和它的 PLT 包装，扫描更宽的范围（0xC0000-0x120000）
    {
        // 尝试多种可能的符号名称（Android 版本间有差异）
        const char *scf_syms[] = {
            "__stack_chk_fail",
            "__stack_chk_fail_local",
        };
        static constexpr uintptr_t kGotScan0 = 0xC0000UL;  // 扩大：原 0xE0000
        static constexpr uintptr_t kGotScan1 = 0x120000UL; // 扩大：原 0x108000
        int scf_total = 0;

        // 预先 mprotect 整个扫描区域（逐页，跳过未映射的间隙）
        for (uintptr_t pg = (dh_base + kGotScan0) & ~0xFFFUL;
             pg < dh_base + kGotScan1; pg += 0x1000) {
            ::mprotect(reinterpret_cast<void*>(pg), 0x1000, PROT_READ | PROT_WRITE);
        }

        for (const char *sym_name : scf_syms) {
            void *real_scf = ::dlsym(RTLD_DEFAULT, sym_name);
            if (!real_scf) {
                LOGI("  dlsym(%s) = nullptr, skip", sym_name);
                continue;
            }
            uintptr_t real_scf_addr = reinterpret_cast<uintptr_t>(real_scf);
            LOGI("  scanning DH GOT for %s = 0x%lx in [0x%lx,0x%lx)",
                 sym_name, real_scf_addr, kGotScan0, kGotScan1);

            uintptr_t *gstart = reinterpret_cast<uintptr_t*>(dh_base + kGotScan0);
            uintptr_t *gend   = reinterpret_cast<uintptr_t*>(dh_base + kGotScan1);
            int scf_count = 0;
            for (uintptr_t *p2 = gstart; p2 < gend; ++p2) {
                uintptr_t pg_addr = reinterpret_cast<uintptr_t>(p2) & ~0xFFFUL;
                // Skip pages that couldn't be made writable (unmapped gaps)
                if (::mprotect(reinterpret_cast<void*>(pg_addr), 0x1000, PROT_READ | PROT_WRITE) != 0) {
                    p2 = reinterpret_cast<uintptr_t*>(pg_addr + 0x1000) - 1;
                    continue;
                }
                if (*p2 == real_scf_addr) {
                    uintptr_t off = reinterpret_cast<uintptr_t>(p2) - dh_base;
                    LOGI("  DH GOT[%s] 0x%lx: patched (real=0x%lx)", sym_name, off, real_scf_addr);
                    *p2 = reinterpret_cast<uintptr_t>(&dh_hooked_stack_chk_fail);
                    ++scf_count;
                    ++scf_total;
                }
            }
            if (scf_count == 0) {
                LOGW("  DH GOT[%s] not found in [0x%lx,0x%lx) (real=0x%lx)",
                     sym_name, kGotScan0, kGotScan1, real_scf_addr);
            }
        }
        if (scf_total == 0) {
            LOGW("  DH GOT[__stack_chk_fail*]: no entries patched! "
                 "stack_chk crash at DH+0x31a38 will reach real abort()");
        }
    }
    // ── 扫描 malloc/openat/fopen 等用于追踪 DexHelper 检测行为 ─────────
    {
        const struct { const char *name; uintptr_t hook; } kScanExtra[] = {
            { "malloc",  reinterpret_cast<uintptr_t>(&dh_hooked_malloc) },
            { "openat",  reinterpret_cast<uintptr_t>(&dh_hooked_openat) },
            { "fopen",   reinterpret_cast<uintptr_t>(&dh_hooked_fopen) },
            // fgets/fread 是 DexHelper 检测 hook 的核心函数：SP 破坏 + 函数能否正常返回
            { "fgets",   reinterpret_cast<uintptr_t>(&dh_hooked_fgets) },
            { "fread",   reinterpret_cast<uintptr_t>(&dh_hooked_fread) },
            // 覆盖 fortified 版本和其他变体
            { "__fgets_chk",   reinterpret_cast<uintptr_t>(&dh_hooked_fgets) },
            { "__fread_chk",   reinterpret_cast<uintptr_t>(&dh_hooked_fread) },
        };
        static constexpr uintptr_t kGotScan0b = 0xE0000UL;
        static constexpr uintptr_t kGotScan1b = 0x108000UL;
        // 确保扫描区域可写（逐页 mprotect，跳过未映射的间隙）
        for (uintptr_t pg2 = (dh_base + kGotScan0b) & ~0xFFFUL;
             pg2 < dh_base + kGotScan1b; pg2 += 0x1000) {
            ::mprotect(reinterpret_cast<void*>(pg2), 0x1000, PROT_READ | PROT_WRITE);
        }
        uintptr_t *gs2 = reinterpret_cast<uintptr_t*>(dh_base + kGotScan0b);
        uintptr_t *ge2 = reinterpret_cast<uintptr_t*>(dh_base + kGotScan1b);
        // 预先解析所有符号地址（避免在扫描循环中逐次调用 dlsym，每次约 5ms）
        // 在 Zygote 阶段已预先设置 gOrigFgets/gOrigFread（通过 fork 继承），
        // 其余符号首次在此处解析后缓存为静态变量。
        struct ScanEntry {
            const char *name;
            uintptr_t   hook;
            uintptr_t   real_addr;  // 0 表示未找到
        };
        static ScanEntry resolved[7] = {};  // 仅初始化一次（重要：通过 Zygote fork 继承后不重复 dlsym）
        static bool resolved_done = false;
        if (!resolved_done) {
            resolved_done = true;
            for (size_t ri = 0; ri < (sizeof(kScanExtra)/sizeof(kScanExtra[0])); ri++) {
                resolved[ri].name = kScanExtra[ri].name;
                resolved[ri].hook = kScanExtra[ri].hook;
                // 优先使用 Zygote 预解析的全局地址（通过 fork 继承，零额外成本）
                void *cached = nullptr;
                const char *nm = kScanExtra[ri].name;
                if (strcmp(nm, "fgets")       == 0) cached = reinterpret_cast<void*>(gOrigFgets);
                else if (strcmp(nm, "fread")  == 0) cached = reinterpret_cast<void*>(gOrigFread);
                else if (strcmp(nm, "fopen")  == 0) cached = gPreCacheFopen;
                else if (strcmp(nm, "malloc") == 0) cached = gPreCacheMalloc;
                else if (strcmp(nm, "openat") == 0) cached = gPreCacheOpenat;
                else if (strcmp(nm, "__fgets_chk") == 0) cached = gPreCacheFgtsCk;
                else if (strcmp(nm, "__fread_chk") == 0) cached = gPreCacheFrdCk;
                if (cached) {
                    resolved[ri].real_addr = reinterpret_cast<uintptr_t>(cached);
                } else {
                    void *fn = ::dlsym(RTLD_DEFAULT, nm);
                    resolved[ri].real_addr = fn ? reinterpret_cast<uintptr_t>(fn) : 0;
                }
            }
        }
        // 一次性扫描 GOT，对所有符号同时匹配（减少扫描次数）
        int scan_cnt[7] = {};
        for (uintptr_t *p3 = gs2; p3 < ge2; ++p3) {
            uintptr_t pg3 = reinterpret_cast<uintptr_t>(p3) & ~0xFFFUL;
            if (::mprotect(reinterpret_cast<void*>(pg3), 0x1000, PROT_READ | PROT_WRITE) != 0) {
                p3 = reinterpret_cast<uintptr_t*>(pg3 + 0x1000) - 1;
                continue;
            }
            uintptr_t val = *p3;
            for (size_t ri = 0; ri < (sizeof(kScanExtra)/sizeof(kScanExtra[0])); ri++) {
                if (resolved[ri].real_addr && val == resolved[ri].real_addr) {
                    uintptr_t off = reinterpret_cast<uintptr_t>(p3) - dh_base;
                    LOGI("  DH GOT[%s] 0x%lx: hooked for tracing", resolved[ri].name, off);
                    *p3 = resolved[ri].hook;
                    ++scan_cnt[ri];
                }
            }
        }
        for (size_t ri = 0; ri < (sizeof(kScanExtra)/sizeof(kScanExtra[0])); ri++) {
            if (resolved[ri].real_addr && scan_cnt[ri] == 0)
                LOGW("  DH GOT[%s] not found in scan range (real=0x%lx)", resolved[ri].name, resolved[ri].real_addr);
        }
    }
    LOGI("DexHelper GOT patch done: %d entries patched (fork/kill/abort/syscall/sigaction/execl)", patched);
}

// forward decl for gOrigMprotect (defined later in hooked_mprotect section)
using MprotectFnFwd = int (*)(void*, size_t, int);
static MprotectFnFwd gOrigMprotectFwd = nullptr;  // set in hooked_mprotect init
// forward decl for uninstall_mprotect_hook (defined later)
static void uninstall_mprotect_hook();

// 建行壳把 JNI_OnLoad 的返回地址留在帧里，再 BR 到未对齐地址触发 SIGBUS。
// 帧上的 lr 是调用点的下一条，跳回去等于没走自毁。
// 关键：未对齐地址处通常是 DexHelper 自己要执行的 LDR 指令，
// 我们需要模拟执行它，否则目标寄存器保持垃圾值，后续代码会崩溃。
static bool try_skip_unaligned_branch(ucontext_t *uc) {
    uintptr_t fp = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[29]));
    if (fp < 0x10000 || (fp & 0xF) != 0) return false;
    uint64_t saved = 0;
    if (!safe_read_bytes(fp + 8, &saved, sizeof(saved))) return false;
    uintptr_t cont = untag_ptr(static_cast<uintptr_t>(saved));
    uintptr_t pc = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.pc));
    if (cont < 0x10000 || (cont & 3u) != 0 || cont == pc) return false;

    // ── 计算 DexHelper 基址并立即 patch GOT 拦截 abort/kill/_exit/syscall ────
    // cont 是 ELF vaddr 0x831c 在 runtime 的位置（固定值，实测确认）
    static constexpr uintptr_t kContElfOff = 0x831cUL;
    if (cont >= kContElfOff) {
        uintptr_t dh_base = cont - kContElfOff;
        // 存入缓存供其他地方使用
        if (gDexHelperBiasCache == 0) gDexHelperBiasCache = dh_base;
        patch_dexhelper_got(dh_base);
    }

    uint32_t cont_ins = 0;
    if (!safe_read_bytes(cont, &cont_ins, sizeof(cont_ins))) return false;

    // ── 模拟未对齐地址处的指令 ─────────────────────────────────────────
    // DexHelper 在未对齐处放置真实指令（通常是 LDR Xt, [Xn, #imm] 或 STR），
    // 通过 SIGBUS 触发我们的 handler；若我们不执行它，目标寄存器保留垃圾值，
    // 后续代码会将其视为 null 而崩溃（实测: LDR x8,[x27,#0x3F8] → x8→null deref）。
    uint32_t unaligned_ins = 0;
    if (safe_read_bytes(pc, &unaligned_ins, sizeof(unaligned_ins))) {
        // 64-bit LDR unsigned offset: (ins & 0xFFC00000) == 0xF9400000
        // 编码: size=11, V=1, opc=01, imm12, Rn, Rt
        if ((unaligned_ins & 0xFFC00000u) == 0xF9400000u) {
            int rt     = static_cast<int>(unaligned_ins & 0x1Fu);
            int rn     = static_cast<int>((unaligned_ins >> 5) & 0x1Fu);
            uint32_t imm12  = (unaligned_ins >> 10) & 0xFFFu;
            uint64_t offset = static_cast<uint64_t>(imm12) * 8u;
            uintptr_t base  = (rn == 31)
                ? static_cast<uintptr_t>(uc->uc_mcontext.sp)
                : untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[rn]));
            uint64_t value = 0;
            if (base > 0x10000u && safe_read_bytes(base + offset, &value, sizeof(value))) {
                uc->uc_mcontext.regs[rt] = static_cast<__u64>(value);
                LOGI("unaligned branch skip: emulated LDR x%d,[x%d,#0x%lx]=0x%lx pc=0x%lx->0x%lx",
                     rt, rn, static_cast<unsigned long>(offset),
                     static_cast<unsigned long>(value), pc, cont);
            } else {
                LOGI("unaligned branch skip: LDR x%d,[x%d,#0x%lx] base=0x%lx FAIL -> keep x%d=0x%lx",
                     rt, rn, static_cast<unsigned long>(offset),
                     static_cast<unsigned long>(base), rt,
                     static_cast<unsigned long>(uc->uc_mcontext.regs[rt]));
            }
        }
        // 32-bit LDR unsigned offset: (ins & 0xFFC00000) == 0xB9400000
        else if ((unaligned_ins & 0xFFC00000u) == 0xB9400000u) {
            int rt     = static_cast<int>(unaligned_ins & 0x1Fu);
            int rn     = static_cast<int>((unaligned_ins >> 5) & 0x1Fu);
            uint32_t imm12  = (unaligned_ins >> 10) & 0xFFFu;
            uint64_t offset = static_cast<uint64_t>(imm12) * 4u;
            uintptr_t base  = (rn == 31)
                ? static_cast<uintptr_t>(uc->uc_mcontext.sp)
                : untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[rn]));
            uint32_t value32 = 0;
            if (base > 0x10000u && safe_read_bytes(base + offset, &value32, sizeof(value32))) {
                uc->uc_mcontext.regs[rt] = static_cast<__u64>(value32);
                LOGI("unaligned branch skip: emulated LDR w%d,[x%d,#0x%lx]=0x%x pc=0x%lx->0x%lx",
                     rt, rn, static_cast<unsigned long>(offset), value32, pc, cont);
            }
        }
    }

    // 打印 continuation 处的运行时指令（DexHelper 代码在文件里是加密的）
    {
        uintptr_t x27 = static_cast<uintptr_t>(uc->uc_mcontext.regs[27]);
        uint64_t slot_val = 0;
        safe_read_bytes(x27 + 0x3F8, &slot_val, sizeof(slot_val));
        // 记录更多寄存器和 GOT 状态以分析检测机制
        uintptr_t x20_val = static_cast<uintptr_t>(uc->uc_mcontext.regs[20]);
        uintptr_t x19_val = static_cast<uintptr_t>(uc->uc_mcontext.regs[19]);
        uintptr_t x0_val  = static_cast<uintptr_t>(uc->uc_mcontext.regs[0]);
        LOGI("unaligned branch: cont=0x%lx x27=0x%lx [x27+0x3F8]=0x%lx x20=0x%lx x19=0x%lx",
             cont, x27, static_cast<unsigned long>(slot_val), x20_val, x19_val);
        // 检查 GOT 是否被 DexHelper 恢复（anti-tamper 机制）
        if (gDexHelperBiasCache != 0) {
            uintptr_t dh_base2 = gDexHelperBiasCache;
            uintptr_t *got_abort = reinterpret_cast<uintptr_t*>(dh_base2 + 0xe9da8UL);
            uintptr_t *got_kill  = reinterpret_cast<uintptr_t*>(dh_base2 + 0xea858UL);
            uintptr_t got_abort_v = 0, got_kill_v = 0;
            safe_read_bytes(reinterpret_cast<uintptr_t>(got_abort), &got_abort_v, sizeof(got_abort_v));
            safe_read_bytes(reinterpret_cast<uintptr_t>(got_kill),  &got_kill_v,  sizeof(got_kill_v));
            LOGI("unaligned branch: GOT abort=0x%lx kill=0x%lx (our_mod=0x%lx)",
                 got_abort_v, got_kill_v, static_cast<uintptr_t>(reinterpret_cast<uintptr_t>(&dh_hooked_abort)));
        }

        // ── 若 [x27+0x3F8] == 0，DexHelper 在 SIGBUS 前执行了 STR XZR,[X27,#0x3F8] ──
        // 该指令是 DexHelper 检测 Xposed 后的自杀路径：清零 context pointer，
        // 使得 continuation 在 LDR X8,[X27,#0x3F8] 后立即以 X8=0 崩溃。
        // 修复方式：在 SIGBUS handler 里向后扫描 pc 附近，找到 STR XZR 并 NOP 掉，
        // 然后把 PC 重置到 STR XZR 的位置重新执行（这次 NOP，slot 不会被清零）。
        // 目标指令编码：
        //   0xF901FF7F = STR XZR,[X27,#0x3F8]
        //   0xF901FB7F = STR XZR,[X27,#0x3F0]
        //   0xF901FF9F = STR XZR,[X28,#0x3F8]
        if (slot_val == 0) {
            // [X27+0x3F8] == 0：DexHelper 检测到 Xposed 时跳过了 context 写入（slot 从未被设置）
            // 策略：用 x20（DexHelper 自身 context struct ptr，ELF data 区）填充该 slot
            // 实验发现：SIGBUS 时 x20 始终指向 DexHelper 内部状态结构（ELF offset ~0xF2000）
            // 这让 cont 处的 LDR X8,[X27,#0x3F8] 能读到有效 context，不再 null deref
            static std::atomic<bool> slot_restore_done{false};
            if (!slot_restore_done.load(std::memory_order_acquire) && x20_val >= 0x10000UL) {
                // x20 应该是 DexHelper data 段里的 context 结构，验证一下可读性
                uint32_t probe = 0;
                bool x20_ok = safe_read_bytes(x20_val, &probe, sizeof(probe));
                LOGI("unaligned branch: slot=0, try x20=0x%lx probe=0x%x ok=%d",
                     x20_val, probe, (int)x20_ok);
                if (x20_ok) {
                    // 把 x20 写入 [X27+0x3F8]，让 cont 代码读到非 null context
                    uintptr_t *slot_ptr = reinterpret_cast<uintptr_t*>(x27 + 0x3F8UL);
                    *slot_ptr = x20_val;
                    // cont 的 LDR W8,[X8,#0x18] 读取 context 的第三个字段（偏移 0x18）
                    // 若该字段为 0，CBZ W8 分支到 0xa4 (自杀路径)。
                    // 在 BSS（全零）context 上，[x20+0x18] = 0。
                    // 把它设成非零（1）让 CBZ 不跳转，走正常路径。
                    // 同时 [x20+0] 是 W27 的来源，用 1 表示"已初始化"
                    uint32_t *ctx_w0  = reinterpret_cast<uint32_t*>(x20_val + 0x0UL);
                    uint32_t *ctx_w18 = reinterpret_cast<uint32_t*>(x20_val + 0x18UL);
                    // 确保 context 页面可写
                    uintptr_t ctx_page = x20_val & ~0xFFFUL;
                    if (gOrigMprotectFwd) {
                        gOrigMprotectFwd(reinterpret_cast<void*>(ctx_page), 0x2000,
                                         PROT_READ | PROT_WRITE);
                    }
                    uint32_t old_w0 = 0, old_w18 = 0;
                    safe_read_bytes(x20_val + 0,    &old_w0,  sizeof(old_w0));
                    safe_read_bytes(x20_val + 0x18, &old_w18, sizeof(old_w18));
                    if (old_w18 == 0) {
                        *ctx_w18 = 1;  // 非零：让 CBZ W8 不触发自杀路径
                        LOGI("unaligned branch: set [x20+0x18]=1 (was 0, patch CBZ suicide)");
                    }
                    if (old_w0 == 0) {
                        *ctx_w0 = 1;  // 非零：W27 初始值
                        LOGI("unaligned branch: set [x20+0x0]=1 (was 0)");
                    }
                    // ── cont+018: LDR X20, [adrp_x20, #0xE20] ───────────────
                    // cont+004 = ADRP X9, ...; cont+008 = ADRP X20, ...
                    // cont+018 LDR X20, [X20, #0xE20] 中的 X20 是由 ADRP 计算的，
                    // 而非 SIGBUS 时 uc 里的 original X20（已被 ADRP 覆盖）。
                    // 因此必须先模拟 ADRP 获得 adrp_x20，再修 [adrp_x20+0xE20]。
                    {
                        uint32_t adrp_ins = 0;
                        uintptr_t adrp_x20 = 0;
                        // 读 cont+008 处的 ADRP X20 指令
                        if (safe_read_bytes(cont + 8, &adrp_ins, sizeof(adrp_ins))) {
                            // ADRP 识别：bits[31]=1, bits[28:24]=10000, bits[4:0]=Rd=20
                            bool is_adrp = (adrp_ins >> 31) == 1 &&
                                           ((adrp_ins >> 24) & 0x1F) == 0x10 &&
                                           (adrp_ins & 0x1F) == 20;
                            if (is_adrp) {
                                uintptr_t pc_page = (cont + 8) & ~0xFFFULL;
                                // immlo = bits[30:29]
                                int64_t immlo = (int64_t)((adrp_ins >> 29) & 3);
                                // immhi = bits[23:5]
                                int64_t immhi = (int64_t)((adrp_ins >> 5) & 0x7FFFF);
                                int64_t imm21 = (immhi << 2) | immlo;
                                // 有符号扩展 21 位
                                if (imm21 & (1LL << 20))
                                    imm21 |= ~((1LL << 21) - 1LL);
                                adrp_x20 = (uintptr_t)((int64_t)pc_page + (imm21 << 12));
                                LOGI("unaligned branch: ADRP X20 → 0x%lx (pc_page=0x%lx imm21=0x%llx)",
                                     adrp_x20, pc_page, (long long)imm21);
                            } else {
                                LOGW("unaligned branch: cont+8 ins=0x%x not ADRP X20, fallback to x20_val",
                                     adrp_ins);
                                adrp_x20 = x20_val;  // fallback
                            }
                        } else {
                            adrp_x20 = x20_val;  // fallback
                        }

                        // 修复 [adrp_x20 + 0xE20]：DexHelper 内部模块结构指针
                        auto mprotect_safe = [&](uintptr_t addr, size_t len, int prot) {
                            uintptr_t pg = addr & ~0xFFFUL;
                            if (gOrigMprotectFwd)
                                gOrigMprotectFwd(reinterpret_cast<void*>(pg), len, prot);
                            else
                                ::mprotect(reinterpret_cast<void*>(pg), len, prot);
                        };
                        mprotect_safe(adrp_x20 + 0xE20UL, 0x2000, PROT_READ | PROT_WRITE);

                        uintptr_t *e20_ptr =
                            reinterpret_cast<uintptr_t*>(adrp_x20 + 0xE20UL);
                        uintptr_t old_e20 = *e20_ptr;
                        if (old_e20 == 0) {
                            // 自引用：new X20 = adrp_x20
                            *e20_ptr = adrp_x20;
                            LOGI("unaligned branch: set [adrp_x20+0xE20]=adrp_x20=0x%lx (was 0)",
                                 adrp_x20);
                        }
                        // [new_x20 + 2] 必须为 0x31（magic byte）
                        uintptr_t new_x20 = *e20_ptr;
                        mprotect_safe(new_x20 + 2, 0x1000, PROT_READ | PROT_WRITE);
                        uint8_t *magic_ptr = reinterpret_cast<uint8_t*>(new_x20 + 2);
                        uint8_t old_magic = *magic_ptr;
                        if (old_magic != 0x31) {
                            *magic_ptr = 0x31;
                            LOGI("unaligned branch: set [new_x20+2]=0x31 (was 0x%x) @0x%lx",
                                 old_magic, new_x20 + 2);
                        }
                    }
                    LOGI("unaligned branch: restored [x27+0x3F8] = x20 = 0x%lx w0=%u w18=%u",
                         x20_val, *ctx_w0, *ctx_w18);
                    slot_restore_done.store(true, std::memory_order_release);
                } else {
                    LOGW("unaligned branch: x20=0x%lx not readable, slot stays 0", x20_val);
                }
            }
            // 卸载 mprotect hook（不再需要）
            uninstall_mprotect_hook();
        }
    }
    // ── NOP out suicide instructions in cont + pre-SIGBUS areas ────────────────
    // DexHelper 两阶段自杀机制（cont 区域和 SIGBUS 触发前指令中均可能存在）：
    //  1. SVC #0：inline syscall 自杀（0xD4000001）
    //  2. STR/STP XZR to SP/X29：故意零化栈 canary → __stack_chk_fail → exit(127)
    //
    // ★ DexHelper 页面是 EXEC-only；必须先无条件 mprotect 加 READ|WRITE，才能读写。
    //   safe_read_bytes 对 EXEC-only 页面会失败，不能用它做预扫描。
    {
        static constexpr uint32_t kNop = 0xD503201Fu;

        auto is_suicide_ins = [](uint32_t ins) -> bool {
            if (ins == 0xD4000001u) return true;          // SVC #0
            uint32_t m = ins & 0xFF0000FFu;
            if (m == 0xF90000FFu || m == 0xF90000BFu ||
                m == 0xB90000FFu || m == 0xB90000BFu) return true;
            uint32_t s = ins & 0xFFC003FFu;
            if (s == 0xA90003FFu || s == 0xA90003BFu) return true;
            return false;
        };

        // 无条件 mprotect 一段区域为 RWX，扫描 NOP，然后恢复 RX
        auto patch_region = [&](uintptr_t start, int n_insns, const char *label) {
            if (start < 0x10000UL || (start & 3u)) return;
            uintptr_t page_s = start & ~0xFFFUL;
            size_t    page_l = 0x4000UL;  // 覆盖 4 页

            auto do_mp = [&](int prot) {
                if (gOrigMprotectFwd)
                    gOrigMprotectFwd(reinterpret_cast<void *>(page_s), page_l, prot);
                else
                    ::mprotect(reinterpret_cast<void *>(page_s), page_l, prot);
            };
            do_mp(PROT_READ | PROT_WRITE | PROT_EXEC);

            uint32_t *cp = reinterpret_cast<uint32_t *>(start);
            int svc_cnt = 0, str_cnt = 0;
            for (int i = 0; i < n_insns; ++i) {
                uint32_t ins = cp[i];
                if (!is_suicide_ins(ins)) continue;
                bool is_svc = (ins == 0xD4000001u);
                cp[i] = kNop;
                LOGI("NOP'd %s at %s+0x%x (0x%lx) orig=0x%08x",
                     is_svc ? "SVC#0" : "canary-corrupt",
                     label, i * 4, start + (uintptr_t)(i * 4), ins);
                if (is_svc) ++svc_cnt; else ++str_cnt;
            }
            __builtin___clear_cache(reinterpret_cast<char *>(page_s),
                                    reinterpret_cast<char *>(page_s) + page_l);
            do_mp(PROT_READ | PROT_EXEC);
            if (svc_cnt || str_cnt)
                LOGI("patch %s: SVC=%d canary=%d", label, svc_cnt, str_cnt);
        };

        // helper: dump raw instructions for diagnosis (first 20 insns)
        auto dump_region = [&](uintptr_t start, int n, const char *label) {
            if (start < 0x10000UL) return;
            uintptr_t pg = start & ~0xFFFUL;
            if (gOrigMprotectFwd)
                gOrigMprotectFwd(reinterpret_cast<void*>(pg), 0x4000, PROT_READ|PROT_EXEC);
            uint32_t *p = reinterpret_cast<uint32_t*>(start);
            for (int i = 0; i < n && i < 20; i += 4) {
                LOGI("DUMP %s+%03x: %08x %08x %08x %08x", label,
                     i*4, p[i], p[i+1], p[i+2], p[i+3]);
            }
        };

        // ① cont 区域前 80 条指令（320 bytes）
        patch_region(cont, 80, "cont");
        // 额外 dump 以便分析（若前次没找到 canary）
        dump_region(cont, 80, "cont");

        // ② pc 附近向前 128 字节（canary 破坏通常在 SIGBUS 触发前）
        {
            uintptr_t scan_start = ((pc & ~3uL) >= 128uL) ? ((pc & ~3uL) - 128uL) : 0uL;
            if (scan_start >= 0x10000UL) {
                patch_region(scan_start, 64, "pre-sigbus");
                dump_region(scan_start, 64, "pre-sig");
            }
        }
    }

    uc->uc_mcontext.pc = cont;
    uc->uc_mcontext.regs[30] = cont;
    LOGI("unaligned branch skip: pc=0x%lx -> 0x%lx ins=0x%x", pc, cont, cont_ins);
    return true;
}

static void dexhelper_sigsegv_handler(int sig, siginfo_t *info, void *uctx) {
    uintptr_t fault_addr = reinterpret_cast<uintptr_t>(info->si_addr);
    ucontext_t *uc = reinterpret_cast<ucontext_t *>(uctx);
    uintptr_t pc = static_cast<uintptr_t>(uc->uc_mcontext.pc);
    pid_t tid = static_cast<pid_t>(syscall(SYS_gettid));
    bool is_main = (gMainTid != 0 && tid == gMainTid);

    // ─── 早期诊断日志（SIGSEGV / SIGBUS）────────────────────────────────────
    if (sig == SIGSEGV || sig == SIGBUS) {
        uintptr_t dh_b = gDexHelperBiasCache;
        bool in_dh = (dh_b != 0 && pc >= dh_b && pc < dh_b + 0x200000UL);
        LOGI("HANDLER-ENTER sig=%d code=%d fault=0x%lx pc=0x%lx(%s) tid=%d dh=0x%lx",
             sig, info->si_code, fault_addr, pc,
             in_dh ? "DH" : "other",
             (int)tid, dh_b);
    }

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
                // ─── 修正 SP：
                // suicide resume 恢复的 SP 来自 DexHelper 崩溃帧，可能比 LoadNativeLibrary
                // 的帧 SP 低若干字节。通过从 gSetClassLoaderReturn 向前扫描找 PACIASP（函数起始），
                // ─── 修正 SP：
                // gLNLSPFromX29Offset 是设置 gSetClassLoaderReturn 时扫 prologue 缓存的
                // "ADD x29, SP, #N" 中的 N，用 x29 - N 重建 LoadNativeLibrary 的帧 SP。
                uintptr_t x29_now = static_cast<uintptr_t>(uc->uc_mcontext.regs[29]);
                uint32_t lnl_off = gLNLSPFromX29Offset;
                uintptr_t corrected_sp = 0;
                if (lnl_off > 0 && lnl_off < 0x1000 && x29_now > 0x10000) {
                    corrected_sp = x29_now - lnl_off;
                    LOGI("SecNeo SCO SP fix: fp=0x%lx N=0x%x corrected_sp=0x%lx (was 0x%lx)",
                         x29_now, lnl_off,
                         static_cast<unsigned long>(corrected_sp),
                         static_cast<unsigned long>(uc->uc_mcontext.sp));
                }
                LOGI("SecNeo SIGILL in SCO: jump to ret=0x%lx (pc_off=0x%lx)",
                     ret, poff_sco);
                uc->uc_mcontext.pc = ret;
                if (corrected_sp > 0x10000) {
                    uc->uc_mcontext.sp = corrected_sp;
                } else {
                    // 兜底：LDP 未运行时补偿 SetClassLoaderOverride 的 32 字节帧
                    if (poff_sco < 0x896394UL - 0x896340UL) {
                        uc->uc_mcontext.sp = uc->uc_mcontext.sp + 32;
                    }
                }
                return;
            }
        }
        // ─── 第二层 AUTIASP：LoadNativeLibrary（或 ART 其他函数）自身的 AUTIASP ───
        // 场景：我们通过信号跳到 LoadNativeLibrary BLR 时，SP 是 DexHelper 层的，
        // 和 LoadNativeLibrary 建帧时 PACIASP 记录的 SP 不同。
        // 函数 epilogue 执行 AUTIASP 时用错误 SP 验证 x30 → ILL_ILLOPN。
        // 修复：strip PAC 高位 from x30，跳过该 AUTIASP 指令（pc+4），
        //      后续 RET (0xD65F03C0) 用 clean x30 安全跳回 LoadNativeLibrary 的调用方。
        if (is_main && ab_ill != 0 && gMainSuicideTries > 0 && addr_in_libart(pc)
                && info != nullptr && info->si_code == ILL_ILLOPN) {
            uintptr_t raw_lr_art = static_cast<uintptr_t>(uc->uc_mcontext.regs[30]);
            uintptr_t stripped_lr = raw_lr_art;
#if defined(__aarch64__)
            {
                register uintptr_t _lr asm("x0") = raw_lr_art;
                asm volatile(".inst 0xDAC143E0\n"  // XPACI X0
                             : "+r"(_lr));
                stripped_lr = _lr;
            }
#else
            stripped_lr = raw_lr_art & 0x0000FFFFFFFFFFFFull;
#endif
            uintptr_t poff_ill = pc - ab_ill;
            LOGI("SecNeo AUTIASP fail in ART epilog: pc_off=0x%lx lr→0x%lx, strip+skip",
                 poff_ill, stripped_lr);
            uc->uc_mcontext.regs[30] = stripped_lr;
            uc->uc_mcontext.pc = pc + 4;
            return;
        }
        // ── 更宽的 AUTIASP 处理：覆盖 libc 等系统库 ───────────────────────────
        // DexHelper watchdog 被 patch 为返回 0 后，调用链里的栈可能未对齐，
        // 导致 libc/__sread/scudo 等函数的 epilogue AUTIASP 签名不匹配 → SIGILL ILL_ILLOPN。
        // 只要在 DexHelper bypass 激活期间（gMainSuicideTries > 0），且 PC 不在我们的代码里，
        // 就 strip PAC 并跳过 AUTIASP，避免进程被 crash handler 杀死。
        // ── 更宽的 AUTIASP 处理：覆盖 DexHelper 加载后的所有 PAC 失败 ────────
        // 当 DexHelper 已被加载和 patch（gDexHelperBiasCache != 0 或 gPatchedIsHooked），
        // 其运行时 watchdog 代码可能以非对齐 SP 调用 libc 函数，导致 AUTIASP 失败。
        // gMainSuicideTries 在未触发 SIGBUS 时仍为 0，所以不能用它作为条件。
        // 只要 DexHelper 被 patch 过（gDexHelperBiasCache 非零），就处理 AUTIASP 失败。
        // ── AUTIASP 失败：用 XPACI X30 原地替换 ──────────────────────────────
        // DexHelper watchdog 在调用 malloc/libc 函数时 SP/PAC-key 状态异常，
        // 导致这些函数 epilogue 的 AUTIASP 验证失败（ILL_ILLOPN）。
        // 策略：将失败处的 AUTIASP（0xD50323BF）原地 patch 为 XPACI X30（0xDAC143FE）。
        // XPACI X30 仅剥离 PAC 位、不做验证，之后 RET 可正确跳回原始 LR。
        // 该 patch 是幂等的：同一地址再次触发 SIGILL 时，XPACI 不是 AUTIASP，
        // 所以 ill_ins == 0xD50323BF 条件不满足，不会重复进入。
        if ((gDexHelperBiasCache != 0 || gPatchedIsHooked || gMainSuicideTries > 0)
                && info != nullptr && info->si_code == ILL_ILLOPN
                && pc > 0x10000UL) {
            uint32_t ill_ins = 0;
            if (safe_read_bytes(pc, &ill_ins, sizeof(ill_ins)) && ill_ins == 0xD50323BFu) {
                // AUTIASP → XPACI X30 (0xDAC143FE)
                // XPACI X30 编码：XPACI X0 = 0xDAC143E0，X30 = 0b11110 = 0x1E
                // → 0xDAC143E0 | 0x1E = 0xDAC143FE
                // 注意：0xDAC143DE 是错误值（bit5=0），会触发 ILL_ILLOPC，必须用 0xDAC143FE
                static constexpr uint32_t kXpaciX30 = 0xDAC143FEu;
                uintptr_t pg = pc & ~0xFFFUL;
                bool mp_ok = false;
                if (gOrigMprotectFwd)
                    mp_ok = (gOrigMprotectFwd(reinterpret_cast<void*>(pg), 0x2000,
                                              PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
                else
                    mp_ok = (::mprotect(reinterpret_cast<void*>(pg), 0x2000,
                                        PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
                if (mp_ok) {
                    uint32_t *insn = reinterpret_cast<uint32_t*>(pc);
                    *insn = kXpaciX30;
                    __builtin___clear_cache(reinterpret_cast<char*>(pc),
                                           reinterpret_cast<char*>(pc + 4));
                    // ── 记录 AUTIASP 上下文，供 SIGSEGV 兜底 handler 使用 ─────────────
                    gAutiaspFiredInDH    = true;
                    gAutiaspSP           = static_cast<uintptr_t>(uc->uc_mcontext.sp);
                    gDhProbeForwardCount = 0;   // 重置转发计数
                    // ── 重扫 GOT：此时 DexHelper 的 lazy PLT 已被解析，
                    //   可以找到之前未解析的 fgets GOT 条目并 hook 住，
                    //   防止后续 fgets 调用再次触发 AUTIASP。
                    {
                        void *real_fgets = ::dlsym(RTLD_DEFAULT, "fgets");
                        void *real_fchk  = ::dlsym(RTLD_DEFAULT, "__fgets_chk");
                        uintptr_t dh2    = gDexHelperBiasCache;
                        if (dh2 && (real_fgets || real_fchk)) {
                            static constexpr uintptr_t kS0 = 0xE0000UL;
                            static constexpr uintptr_t kS1 = 0x108000UL;
                            uintptr_t *gs = reinterpret_cast<uintptr_t*>(dh2 + kS0);
                            uintptr_t *ge = reinterpret_cast<uintptr_t*>(dh2 + kS1);
                            uintptr_t hook_addr = reinterpret_cast<uintptr_t>(&dh_hooked_fgets);
                            uintptr_t rf = real_fgets ? reinterpret_cast<uintptr_t>(real_fgets) : 0;
                            uintptr_t rc = real_fchk  ? reinterpret_cast<uintptr_t>(real_fchk)  : 0;
                            int found = 0;
                            for (uintptr_t *p = gs; p < ge; ++p) {
                                uintptr_t pg3 = reinterpret_cast<uintptr_t>(p) & ~0xFFFUL;
                                if (::mprotect(reinterpret_cast<void*>(pg3), 0x1000, PROT_READ | PROT_WRITE) != 0) {
                                    p = reinterpret_cast<uintptr_t*>(pg3 + 0x1000) - 1;
                                    continue;
                                }
                                if ((rf && *p == rf) || (rc && *p == rc)) {
                                    uintptr_t off = reinterpret_cast<uintptr_t>(p) - dh2;
                                    LOGI("AUTIASP-rescan: DH GOT[fgets] 0x%lx → hook", off);
                                    *p = hook_addr;
                                    ++found;
                                }
                            }
                            if (found == 0) {
                                LOGI("AUTIASP-rescan: no new fgets GOT entry found");
                            }
                        }
                    }
                    // ── 关键：让 __sread 返回 0（EOF/错误）而非实际读取的字节数 ──────────
                    // DexHelper 检测逻辑：如果 fgets 在 SP 被破坏后正常返回（非 NULL），
                    // 说明被 hook 了。通过强制 __sread 返回 0，fgets 返回 NULL（EOF），
                    // DexHelper 认为"未 hook"，跳过 kill 路径。
                    // 同时：直接跳到调用者，跳过 __sread 的 epilogue（LDP/ADD/RET），
                    // 因为 SP 已被 DexHelper 破坏，执行 epilogue 会从错误地址加载寄存器。
                    uintptr_t raw_lr = static_cast<uintptr_t>(uc->uc_mcontext.regs[30]);
                    uintptr_t stripped_lr = raw_lr;
#if defined(__aarch64__)
                    {
                        register uintptr_t _lr asm("x0") = raw_lr;
                        asm volatile(".inst 0xDAC143E0\n" : "+r"(_lr));  // XPACI X0
                        stripped_lr = _lr;
                    }
#else
                    stripped_lr = raw_lr & 0x0000FFFFFFFFFFFFull;
#endif
                    // 读取 AUTIASP 后面的指令，分析 epilogue 结构
                    uint32_t instr1 = 0, instr2 = 0, instr3 = 0;
                    safe_read_bytes(pc + 4,  &instr1, 4);
                    safe_read_bytes(pc + 8,  &instr2, 4);
                    safe_read_bytes(pc + 12, &instr3, 4);
                    uintptr_t sp_val = static_cast<uintptr_t>(uc->uc_mcontext.sp);
                    LOGI("AUTIASP epilogue: pc=0x%lx sp=0x%lx lr=0x%lx stripped_lr=0x%lx "
                         "+4=0x%08x +8=0x%08x +12=0x%08x x0=0x%lx",
                         pc, sp_val, raw_lr, stripped_lr,
                         instr1, instr2, instr3,
                         static_cast<uintptr_t>(uc->uc_mcontext.regs[0]));

                    if (stripped_lr > 0x10000UL) {
                        // 策略：PC 保持不变（重试 XPACI X30），让 epilogue 正常执行
                        // epilogue 会正确恢复 x29/x30/SP，然后 RET 跳回 fgets
                        uintptr_t fp = static_cast<uintptr_t>(uc->uc_mcontext.regs[29]);
                        LOGI("AUTIASP epilogue: fp=0x%lx", fp);
                        // 只有在 DexHelper 已知范围内才将 x0 置 0（让 __sread 返回 0 字节）。
                        // 在外部库触发的 AUTIASP 中，强行置 0 会污染该函数返回值，
                        // 导致调用方计算出坏指针（如 0x11100000034），进而在 scudo 崩溃。
                        bool pc_in_dh_exact = (gDexHelperBiasCache != 0
                                               && pc >= gDexHelperBiasCache
                                               && pc < gDexHelperBiasCache + 0x200000UL);
                        if (pc_in_dh_exact) {
                            uc->uc_mcontext.regs[0] = 0;
                        }
                        // 重试 XPACI 指令（让 epilogue 自然执行）
                        LOGI("AUTIASP→XPACI X30 patch at 0x%lx (DH patched, tries=%d); "
                             "%s retrying (epilogue will run, sp=0x%lx)",
                             pc, gMainSuicideTries,
                             pc_in_dh_exact ? "x0=0" : "x0=keep", sp_val);
                    } else {
                        // LR 无效（如 DexHelper 注入了 kill sentinel 0x10/0x20 等小地址）。
                        // 重试 AUTIASP→RET 会跳到该无效地址再次崩溃。
                        // 修复：从帧链 [x29+8] 读上层真实调用者返回地址并直接跳过去。
                        uintptr_t fp2 = static_cast<uintptr_t>(uc->uc_mcontext.regs[29]);
                        uintptr_t real_ret2 = 0;
                        // 尝试逐层向上找有效的 caller return address
                        for (int _depth = 0; _depth < 8 && fp2 > 0x10000UL; _depth++) {
                            uintptr_t ret_slot = fp2 + 8;
                            if ((ret_slot & 7) != 0) break;
                            uintptr_t cand = 0;
                            volatile uintptr_t *pp = reinterpret_cast<volatile uintptr_t*>(ret_slot);
                            cand = *pp;
#if defined(__aarch64__)
                            {
                                register uintptr_t _c asm("x0") = cand;
                                asm volatile(".inst 0xDAC143E0\n" : "+r"(_c));  // XPACI
                                cand = _c;
                            }
#endif
                            if (cand > 0x10000UL) {
                                real_ret2 = cand;
                                break;
                            }
                            // 读 [fp] = prev_fp 继续向上
                            uintptr_t prev_fp = 0;
                            volatile uintptr_t *pfp = reinterpret_cast<volatile uintptr_t*>(fp2);
                            prev_fp = *pfp;
                            fp2 = prev_fp;
                        }
                        LOGI("AUTIASP→XPACI X30 patch at 0x%lx (DH patched, tries=%d); "
                             "bad LR=0x%lx → frame-chain ret=0x%lx is_main=%d",
                             pc, gMainSuicideTries, stripped_lr, real_ret2, (int)is_main);
                        if (real_ret2 > 0x10000UL) {
                            uc->uc_mcontext.pc = real_ret2;
                            return;
                        }
                        // 帧链也无效：
                        // 非主线程（DexHelper watchdog）→ 直接退出线程，避免冻结进程
                        if (!is_main) {
                            LOGI("AUTIASP bad LR non-main tid=%d → exit thread", tid);
                            syscall(SYS_exit, 0);
                            __builtin_unreachable();
                        }
                        // 主线程无法恢复：重试（后续会被 main-suicide 拦截）
                        LOGI("AUTIASP bad LR, frame-chain also invalid - retrying");
                    }
                    return;
                }
                // mprotect 失败：fallback——剥离 PAC 后 skip+4
                uintptr_t raw_lr = static_cast<uintptr_t>(uc->uc_mcontext.regs[30]);
                uintptr_t stripped_lr = raw_lr;
#if defined(__aarch64__)
                {
                    register uintptr_t _lr asm("x0") = raw_lr;
                    asm volatile(".inst 0xDAC143E0\n" : "+r"(_lr));  // XPACI X0
                    stripped_lr = _lr;
                }
#else
                stripped_lr = raw_lr & 0x0000FFFFFFFFFFFFull;
#endif
                LOGI("AUTIASP fail mprotect err (DH patched, tries=%d): skip+4 pc=0x%lx lr=0x%lx->0x%lx",
                     gMainSuicideTries, pc, raw_lr, stripped_lr);
                uc->uc_mcontext.regs[30] = stripped_lr;
                uc->uc_mcontext.pc = pc + 4;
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
        LOGI("unaligned SIGBUS main: fault=0x%lx fp=0x%lx x0=0x%lx x1=0x%lx x8=0x%lx x27=0x%lx x28=0x%lx lr=0x%lx",
             fault_addr, static_cast<uintptr_t>(uc->uc_mcontext.regs[29]),
             static_cast<uintptr_t>(uc->uc_mcontext.regs[0]),
             static_cast<uintptr_t>(uc->uc_mcontext.regs[1]),
             static_cast<uintptr_t>(uc->uc_mcontext.regs[8]),
             static_cast<uintptr_t>(uc->uc_mcontext.regs[27]),
             static_cast<uintptr_t>(uc->uc_mcontext.regs[28]),
             static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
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
        // ── 最后 fallback：X30 通常是 BR 跳到垃圾地址前保存的合法返回地址 ──
        // DexHelper 执行 `BR X<n>` (garbage) 时 X30 仍是调用方的 LR。
        // 若 X30 是有效对齐地址（非 DexHelper / 非 libart），直接 return to X30。
        {
            uintptr_t x30 = static_cast<uintptr_t>(uc->uc_mcontext.regs[30]);
#if defined(__aarch64__)
            { register uintptr_t _l asm("x0") = x30;
              asm volatile(".inst 0xDAC143E0\n" : "+r"(_l));  // XPACI X0
              x30 = _l; }
#endif
            uintptr_t dh_b = gDexHelperBiasCache;
            bool x30_in_dh = (dh_b != 0 && x30 >= dh_b && x30 < dh_b + 0x200000UL);
            if (x30 > 0x10000UL && (x30 & 3u) == 0 && !x30_in_dh && !addr_in_libart(x30)) {
                LOGI("unaligned SIGBUS: all strategies failed, returning to X30=0x%lx (tries=%d)",
                     x30, gMainSuicideTries);
                uc->uc_mcontext.pc = x30;
                uc->uc_mcontext.regs[0] = 0;
                ++gMainSuicideTries;
                return;
            }
        }
        forward_to_original(sig, info, uctx);
        return;
    }

    // ─── 情形0x: DexHelper kill 拦截（null 解引用 / ACCERR non-exec kill）────
    // A) SEGV_MAPERR: fault_addr < 0x1000（写入 null 地址触发）
    // B) SEGV_ACCERR: fault_addr == pc，DexHelper 把自身代码页标为 non-exec，
    //    故意跳入触发 SIGSEGV；DexHelper 的 handler 本来负责恢复权限，
    //    我们替换后需要自己拦截，直接 RET 跳回 LR。
    // 策略：跳到 LR（从 DexHelper kill 函数返回），让进程继续存活。
    // 特殊情形：LR == PC（DexHelper kill 通过 blr x0 / br x0 自跳），
    //   此时不能跳 LR（死循环），改为从帧链 [x29+8] 读取真实返回地址。
    {
        uintptr_t dh_bias = gDexHelperBiasCache;
        if (dh_bias == 0) dh_bias = so_bias(kDexHelperSo);
        bool pc_in_dh = (dh_bias != 0 && pc >= dh_bias && pc < dh_bias + 0x200000UL);
        bool is_null_kill  = (fault_addr < 0x1000UL);
        bool is_accerr_kill = (info->si_code == SEGV_ACCERR && fault_addr == pc);
        if (pc_in_dh && (is_null_kill || is_accerr_kill)) {
#if defined(__aarch64__)
            // ── 特殊情形 DH+0xa6bc4：检测函数 epilogue 处 ldr x8,[x22,0x28] ──
            // x22=NULL 导致 null-kill。之前"恢复 x22+重试"会让检测函数继续执行，
            // 进而调用 libc 函数时 x0=NULL+0x6040 再次崩溃，形成无限循环。
            // 正确做法：直接返回到 x30（=检测函数调用方的下一条指令，通常 DH+0xa6c98）
            // 并将 x0 置 0（让调用方认为"未检测到"），彻底跳过检测函数的后续代码。
            if (is_null_kill && fault_addr == 0x28UL && pc - dh_bias == 0xa6bc4UL) {
                uintptr_t lr30 = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
#if defined(__aarch64__)
                { register uintptr_t _l asm("x0") = lr30;
                  asm volatile(".inst 0xDAC143E0\n" : "+r"(_l));  // XPACI
                  lr30 = _l; }
#endif
                LOGI("DH+0xa6bc4 null-kill(x22=NULL): skip detection → return to LR=0x%lx x0=0",
                     lr30);
                if (lr30 > 0x10000UL && lr30 != pc) {
                    uc->uc_mcontext.pc = lr30;
                    uc->uc_mcontext.regs[0] = 0;
                    return;
                }
                // LR 不可用：fallthrough 到 frame-chain 路径
            }
#endif

            uintptr_t lr = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
            // Strip PAC from LR (in case it's signed)
            uintptr_t stripped_lr = lr;
#if defined(__aarch64__)
            {
                register uintptr_t _lr asm("x0") = lr;
                asm volatile(".inst 0xDAC143E0\n" : "+r"(_lr));  // XPACI X0
                stripped_lr = _lr;
            }
#endif

            // 检测 LR == PC（指向同一 DexHelper 地址），直接跳会死循环。
            // 改从帧链 [x29+8] 读真实调用者返回地址。
            bool lr_loops_back = (stripped_lr == pc) ||
                                 (dh_bias != 0 && stripped_lr >= dh_bias &&
                                         stripped_lr < dh_bias + 0x200000UL);
            if (lr_loops_back) {
#if defined(__aarch64__)
                uintptr_t fp = static_cast<uintptr_t>(uc->uc_mcontext.regs[29]);
                uintptr_t real_ret = 0;
                // [x29+8] 是 DexHelper kill 函数 prologue 保存的调用者 LR
                if (fp > 0x10000UL) {
                    // 安全读：用 __builtin_expect + 检查对齐
                    uintptr_t ret_slot = fp + 8;
                    if ((ret_slot & 7) == 0) {
                        // 通过信号安全读（在信号 handler 里）
                        volatile uintptr_t *p = reinterpret_cast<volatile uintptr_t *>(ret_slot);
                        // 只要地址映射正常就不会再触发 SIGSEGV（已在 altstack）
                        real_ret = *p;
                        // Strip PAC
                        register uintptr_t _r asm("x0") = real_ret;
                        asm volatile(".inst 0xDAC143E0\n" : "+r"(_r));  // XPACI X0
                        real_ret = _r;
                    }
                }
                LOGI("DexHelper kill intercepted(%s): pc=DH+0x%lx fault=0x%lx lr=0x%lx (tries=%d)"
                     " -> frame-chain ret=0x%lx",
                     is_accerr_kill ? "ACCERR-nonexec" : "null-kill",
                     pc - dh_bias, fault_addr, lr, gMainSuicideTries, real_ret);
                // ── v1.51: ACCERR probe-1 修复 ─────────────────────────────────────────
                // 若 dflag=1（DH+0x47e44 正在探测上下文中），直接跳 DH+0x47e08，
                // 让 DH 自己调 siglongjmp 回 DH+0x47e44 retval=1，完成 probe-1。
                // 旧版：总是跳 frame-chain (DH+0xa6680)，导致探测状态错乱，
                //   probe-2 以过期 PAC-加密 jmpbuf 调 siglongjmp → crash。
                if (is_accerr_kill && dh_bias != 0) {
                    static constexpr uintptr_t kDFlagOff2    = 0xf2fd0UL;
                    static constexpr uintptr_t kDHSigsegvOff2 = 0x47e08UL;
                    volatile uint32_t* dflag_p2 =
                        reinterpret_cast<volatile uint32_t*>(dh_bias + kDFlagOff2);
                    if (*dflag_p2 != 0) {
                        uintptr_t dh_handler2 = dh_bias + kDHSigsegvOff2;
                        LOGI("ACCERR probe v1.51: dflag=%u → redirect to DH+0x47e08 "
                             "(skip frame-chain; DH handles siglongjmp to DH+0x47e44 retval=1)",
                             (uint32_t)*dflag_p2);
                        // 释放 DexHelper 门（先 unhook pthread_create 防止 DexHelper 反检测）
                        unhook_pthread_create();
                        gDexLoading.store(false, std::memory_order_release);
                        LOGI("ACCERR probe v1.51: gate released");
                        // 提升主线程调度优先级 + 大核亲和性
                        {
                            struct sched_param sp{}; sp.sched_priority = 1;
                            if (::sched_setscheduler(0, SCHED_RR, &sp) != 0)
                                ::setpriority(PRIO_PROCESS, 0, -15);
                            cpu_set_t big; CPU_ZERO(&big);
                            for (int _c = 4; _c <= 7; _c++) CPU_SET(_c, &big);
                            if (::sched_setaffinity(0, sizeof(big), &big) != 0) {
                                CPU_ZERO(&big); for (int _c = 0; _c < 8; _c++) CPU_SET(_c, &big);
                                ::sched_setaffinity(0, sizeof(big), &big);
                            }
                            LOGI("ACCERR probe v1.51: main thread SCHED_RR+big-core set");
                        }
                        // 启动持续大核推送线程（覆盖 DEX 解密窗口）
                        ::pthread_create(nullptr, nullptr, [](void*) -> void* {
                            cpu_set_t big; CPU_ZERO(&big);
                            for (int c = 4; c <= 7; c++) CPU_SET(c, &big);
                            for (int iter = 0; iter < 300; iter++) {
                                DIR* td = opendir("/proc/self/task");
                                if (td) {
                                    struct dirent* e;
                                    while ((e = readdir(td)) != nullptr) {
                                        if (e->d_name[0] == '.') continue;
                                        pid_t t2 = (pid_t)atoi(e->d_name);
                                        if (t2 > 0)
                                            ::sched_setaffinity(t2, sizeof(big), &big);
                                    }
                                    closedir(td);
                                }
                                struct timespec ts{0, 50'000'000};
                                nanosleep(&ts, nullptr);
                            }
                            return nullptr;
                        }, nullptr);
                        uc->uc_mcontext.pc = dh_handler2;
                        return;
                    }
                    // dflag=0：不在 sigsetjmp 探测上下文
                    // v1.51: 对于 ACCERR（非 null-kill），直接用 LR 恢复执行，
                    // 跳过 BLR→DH+0xC0308，让 DH 自然继续（x0=0 假装成功）。
                    // 这样 DH+0xa6680 不会被执行，probe-2 也不会触发，
                    // 避免了 stale-jmpbuf 崩溃。
                    // 注：stripped_lr 仍在 DH 范围但不等于 pc，用它安全（不会死循环）。
                    if (stripped_lr > 0x10000UL && stripped_lr != pc) {
                        LOGI("ACCERR probe v1.51: dflag=0 → resume at LR=DH+0x%lx (skip BLR, x0=0)",
                             stripped_lr - dh_bias);
                        uc->uc_mcontext.pc          = stripped_lr;
                        uc->uc_mcontext.regs[0]     = 0;
                        return;
                    }
                }
                if (real_ret > 0x10000UL) {
                    // ── ACCERR 且 dflag=1 已在上面处理，这里到达说明 dflag=1 路径未用
                    // （理论上不应到达这里），或者是 null-kill 的 frame-chain 路径
                    if (is_accerr_kill) {
                        gAutiaspFiredInDH    = true;
                        gDhProbeForwardCount = 0;
                        LOGI("ACCERR probe→DH+0x%lx (fc, fallback): gAutiaspFiredInDH=true",
                             real_ret - dh_bias);
                    }
                    uc->uc_mcontext.pc = real_ret;
                    uc->uc_mcontext.regs[0] = 0;
                    return;
                }
                // 帧链也读不到有效地址：尝试 x29 再上一层 [x29+0]+8
                if (fp > 0x10000UL) {
                    uintptr_t prev_fp = 0;
                    volatile uintptr_t *pp = reinterpret_cast<volatile uintptr_t *>(fp);
                    if (((uintptr_t)pp & 7) == 0) prev_fp = *pp;
                    if (prev_fp > 0x10000UL) {
                        uintptr_t ret2 = 0;
                        volatile uintptr_t *p2 = reinterpret_cast<volatile uintptr_t *>(prev_fp + 8);
                        if (((uintptr_t)p2 & 7) == 0) {
                            ret2 = *p2;
                            register uintptr_t _r2 asm("x0") = ret2;
                            asm volatile(".inst 0xDAC143E0\n" : "+r"(_r2));
                            ret2 = _r2;
                        }
                        LOGI("DexHelper kill: frame-chain L2 ret=0x%lx", ret2);
                        if (ret2 > 0x10000UL) {
                            if (is_accerr_kill) {
                                gAutiaspFiredInDH    = true;
                                gDhProbeForwardCount = 0;
                            }
                            uc->uc_mcontext.pc = ret2;
                            uc->uc_mcontext.regs[0] = 0;
                            return;
                        }
                    }
                }
#endif
                // 完全没有有效返回地址：park
                LOGI("DexHelper kill: LR loops back and frame-chain invalid, parking");
                uc->uc_mcontext.pc = reinterpret_cast<uintptr_t>(&youzeng_main_suicide_park);
                uc->uc_mcontext.sp = reinterpret_cast<uintptr_t>(gParkStack + sizeof(gParkStack) - 16);
                uc->uc_mcontext.regs[29] = 0;
                uc->uc_mcontext.regs[30] = reinterpret_cast<uintptr_t>(&youzeng_main_suicide_park);
                return;
            }

            LOGI("DexHelper kill intercepted(%s): pc=DH+0x%lx fault=0x%lx lr=0x%lx (tries=%d) -> return",
                 is_accerr_kill ? "ACCERR-nonexec" : "null-kill",
                 pc - dh_bias, fault_addr, lr, gMainSuicideTries);
            if (stripped_lr > 0x10000UL) {
                uc->uc_mcontext.pc = stripped_lr;
                uc->uc_mcontext.regs[0] = 0;  // 假装返回 0（成功）
                return;
            }
            // LR 无效：park 主线程避免反复崩溃
            LOGI("DexHelper null-kill: LR invalid (0x%lx), parking", lr);
            uc->uc_mcontext.pc = reinterpret_cast<uintptr_t>(&youzeng_main_suicide_park);
            uc->uc_mcontext.sp = reinterpret_cast<uintptr_t>(gParkStack + sizeof(gParkStack) - 16);
            uc->uc_mcontext.regs[29] = 0;
            uc->uc_mcontext.regs[30] = reinterpret_cast<uintptr_t>(&youzeng_main_suicide_park);
            return;
        }
    }

    // ─── 情形DH-FGETS: AUTIASP patch 后 fgets 内部 null 解引用 ──────────────
    // 场景：DexHelper maps scan 调用 fgets（via 未 hook 的 PLT at DH+0x2BFF0），
    //       AUTIASP 失败 → 我们 patch AUTIASP→XPACI，XPACI RET 跳到 fgets 内部
    //       某处，fgets 访问 null 指针 → SIGSEGV SEGV_MAPERR fault_addr=0。
    // 策略：跳到 DexHelper maps scan 在 fgets 调用后的位置（DH+0xa6c68），
    //       x0=0（fgets 返回 NULL），让 DexHelper 认为 maps 扫描没发现问题（x19=0）。
    if (sig == SIGSEGV && gAutiaspFiredInDH
            && fault_addr < 0x10UL
            && gDexHelperBiasCache != 0
            && pc > 0x10000UL) {
        uintptr_t dh_ret = gDexHelperBiasCache + 0xa6c68UL;
        // 验证 PC 不在 DexHelper（否则按 null-kill 处理）
        bool pc_in_dh2 = (pc >= gDexHelperBiasCache && pc < gDexHelperBiasCache + 0x200000UL);
        if (!pc_in_dh2) {
            LOGI("DH-fgets null-deref: pc=0x%lx fault=0x%lx → jump DH+0xa6c68=0x%lx x0=0",
                 pc, fault_addr, dh_ret);
            gAutiaspFiredInDH    = false;   // 清除标志，避免重入
            gDhProbeForwardCount = 0;
            uc->uc_mcontext.pc = dh_ret;
            uc->uc_mcontext.regs[0] = 0;  // fgets returns NULL
            return;
        }
    }

    // ─── 情形DH-STACK-PROBE: DexHelper 探测栈 guard page ───────────────────
    // DH 计算 SP - stack_size ≈ guard page 地址，故意读它 → SEGV_ACCERR
    // 目的：检测 SIGSEGV handler 是否被替换。
    // 策略：skip the probe，返回 LR，x0=0（表示"探测未发现问题"）
    // 也在 mprotect hook 时把函数入口 patch 成 MOV X0,0;RET（kCGBSuicideFnOffsets 0x491CCUL）
    if (sig == SIGSEGV && info->si_code == SEGV_ACCERR
            && gDexHelperBiasCache != 0) {
        uintptr_t dh_base2 = gDexHelperBiasCache;
        uintptr_t dh_end2  = dh_base2 + 0x200000UL;
        bool pc_in_dh2 = (pc >= dh_base2 && pc < dh_end2);
        uintptr_t sp_check = static_cast<uintptr_t>(uc->uc_mcontext.sp);
        // Guard page check: fault is in a large range below SP (stack guard region)
        // CGB DH+0x491cc uses ~21MB stack probe, so upper bound must be > 21MB.
        // Observed: sp=0x7fce71d950, fault=0x7fcdf26eb0 → sp-fault=0x14aaaa0 (~21.7MB)
        // Use generous range: 1MB to 64MB below SP.
        bool fault_in_stack_guard = (sp_check > fault_addr
                                     && (sp_check - fault_addr) > 0x100000UL
                                     && (sp_check - fault_addr) < 0x4000000UL);
        // Also directly match the known CGB DH stackguard probe entry point.
        // Handles cases where the range check fails (e.g., SP already updated by pre-indexed store).
        bool is_known_probe_fn = (pc == dh_base2 + 0x491CCUL);
        if (pc_in_dh2 && (fault_in_stack_guard || is_known_probe_fn)) {
            // Log instructions around pc
            uint32_t insns[8] = {};
            for (int i = 0; i < 8; i++)
                safe_read_bytes(pc + (uintptr_t)(i * 4), &insns[i], 4);
            LOGI("DH-stack-probe: ACCERR pc=DH+0x%lx fault=0x%lx sp=0x%lx sp-fault=0x%lx",
                 pc - dh_base2, fault_addr, sp_check, sp_check - fault_addr);
            LOGI("DH-stack-probe: insns @pc: %08x %08x %08x %08x",
                 insns[0], insns[1], insns[2], insns[3]);
            uintptr_t lr2 = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
            if (lr2 > 0x10000UL) {
                // Also try to patch the function entry at pc (or walk back to find it)
                // so future calls don't crash
                {
                    // Walk back up to 128 instructions to find function entry (preceded by RET)
                    uintptr_t fn_start = pc;
                    for (int back = 1; back <= 32; back++) {
                        uintptr_t candidate = pc - static_cast<uintptr_t>(back) * 4;
                        uint32_t prev_insn = 0;
                        if (!safe_read_bytes(candidate, &prev_insn, 4)) break;
                        if (prev_insn == 0xD65F03C0u) {
                            // RET found → function starts at candidate+4
                            fn_start = candidate + 4;
                            break;
                        }
                    }
                    if (fn_start != pc) {
                        LOGI("DH-stack-probe: fn_start=DH+0x%lx (found by walking back from DH+0x%lx)",
                             fn_start - dh_base2, pc - dh_base2);
                    } else {
                        LOGI("DH-stack-probe: fn_start=DH+0x%lx (== pc, no preceding RET found)",
                             pc - dh_base2);
                    }
                    // DH+0x491cc 也是自杀探测函数，同样 patch 成 ret0
                    if (patch_ret0_at(reinterpret_cast<void*>(fn_start), "stackguard.probe.cgb.runtime")) {
                        LOGI("DH-stack-probe: patched fn_start=DH+0x%lx with MOV X0,0;RET",
                             fn_start - dh_base2);
                    }
                }
                LOGI("DH-stack-probe: → skip probe, return to LR=0x%lx x0=0", lr2);
                uc->uc_mcontext.pc      = lr2;
                uc->uc_mcontext.regs[0] = 0;
                return;
            }
        }
    }

    // ─── 情形DH-POISON-TSD: DexHelper 毒 TSD 指针 ─────────────────────────
    // DexHelper 检测到 bypass 后，把 scudo allocator 的 mutex/TSD 地址替换成
    // 一个超出 39-bit VA 范围的"毒指针"（如 0x11100000034），下次 malloc 时
    // scudo CAS 崩溃（mmap 无法映射该地址，内核拒绝）。
    // 策略：从 x29 帧链向上回溯，找到 DexHelper 的 malloc 调用 LR，
    //       直接跳回 DexHelper 并以 x0=0（NULL）模拟 malloc 失败返回，
    //       跳过整个 scudo 路径。
    if (sig == SIGSEGV && info->si_code == SEGV_MAPERR
            && fault_addr != pc
            && fault_addr > 0x1000000000UL   // > 16GB → 明显是毒指针
            && gDexHelperBiasCache != 0) {
        uintptr_t dh_base = gDexHelperBiasCache;
        uintptr_t dh_end  = dh_base + 0x200000UL;
        uintptr_t fp = static_cast<uintptr_t>(uc->uc_mcontext.regs[29]);

        LOGI("DH-poison-TSD: fault=0x%lx pc=0x%lx lr=0x%lx fp=0x%lx; walking frames",
             fault_addr, pc,
             untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[30])), fp);

        for (int depth = 0; depth < 32; ++depth) {
            if (fp < 0x10000UL || (fp & 7u) != 0) break;
            uintptr_t saved_fp = 0, saved_lr = 0;
            if (!safe_read_bytes(fp,     &saved_fp, sizeof(saved_fp))) break;
            if (!safe_read_bytes(fp + 8, &saved_lr, sizeof(saved_lr))) break;

            // Strip PAC from saved_lr
            uintptr_t stripped = saved_lr;
#if defined(__aarch64__)
            {
                register uintptr_t _r asm("x0") = saved_lr;
                asm volatile(".inst 0xDAC143E0\n" : "+r"(_r));  // XPACI X0
                stripped = _r;
            }
#endif
            LOGI("DH-poison-TSD walk[%d]: fp=0x%lx saved_lr=0x%lx stripped=0x%lx",
                 depth, fp, saved_lr, stripped);

            if (stripped >= dh_base && stripped < dh_end) {
                // 找到 DexHelper 帧（调用 TSD zero-init 的位置）
                // 现象：DH 的 TSD（Thread Specific Data）指针初始为 poison sentinel
                //       0xfff901010101，DH 在用它之前会 zero-init struct，
                //       但 poison 地址根本没有映射 → SIGSEGV。
                //
                // 修复策略：
                //   1. 找出哪个寄存器持有 poison 值（与 fault_addr 高位相同）
                //   2. 把该寄存器替换为预分配的 512 字节合法缓冲区
                //   3. 同时扫描 TLS / 栈范围，把内存里存储的同一 poison 值也替换掉
                //      （这样下次 DH 读 TSD 也能拿到有效指针，不会再次崩溃）
                //   4. 从 *同一条 PC* 继续执行（不跳 LR），让 DH 用修好的指针完成
                //      STR/STP 初始化序列

                // ── 诊断日志 ──────────────────────────────────────────────
                uint32_t insn_at_pc = 0;
                safe_read_bytes(pc, &insn_at_pc, 4);
                uint32_t insn_p4 = 0, insn_p8 = 0, insn_p12 = 0;
                safe_read_bytes(pc + 4,  &insn_p4,  4);
                safe_read_bytes(pc + 8,  &insn_p8,  4);
                safe_read_bytes(pc + 12, &insn_p12, 4);
                LOGI("DH-poison-TSD: DH frame depth=%d ret=DH+0x%lx; pc=DH+0x%lx insn=%08x +4=%08x +8=%08x +12=%08x",
                     depth, stripped - dh_base, pc - dh_base,
                     insn_at_pc, insn_p4, insn_p8, insn_p12);
                // 打印全部 x0-x30
                for (int ri = 0; ri < 31; ri++) {
                    LOGI("DH-poison-TSD: X%d=0x%lx", ri, (uintptr_t)uc->uc_mcontext.regs[ri]);
                }
                LOGI("DH-poison-TSD: sp=0x%lx lr(x30)=0x%lx",
                     (uintptr_t)uc->uc_mcontext.sp,
                     (uintptr_t)uc->uc_mcontext.regs[30]);

                // ── 预分配 DH TSD 缓冲区（静态，signal-safe）──────────────
                // 1024 字节足够容纳 DH 的任何 TSD struct（已知 malloc(224)）
                // aligned(16) 保证 SIMD 访问安全
                static uint8_t gDhTsdStorage[1024] __attribute__((aligned(16)));
                static uintptr_t gDhTsdPtr = 0;  // 记录已分配的缓冲地址
                if (gDhTsdPtr == 0) {
                    __builtin_memset(gDhTsdStorage, 0, sizeof(gDhTsdStorage));
                    gDhTsdPtr = reinterpret_cast<uintptr_t>(gDhTsdStorage);
                }
                void* tsd_buf = reinterpret_cast<void*>(gDhTsdPtr);

                // ── 识别并修复持有 poison 值的寄存器 ──────────────────────
                // 匹配条件：bits 32-55 相同（忽略顶字节 MTE tag，bit 56-63）
                // fault_addr = 0x00c7014cfc5580a0 → fault_hi = 0xc7014c
                // X8 = 0x08c7014cfc558040（MTE top byte = 0x08）→ 旧方案不匹配；去掉顶字节后匹配。
                uint64_t fault_hi = (fault_addr >> 32) & 0x00FFFFFFU;  // bits 32-55，strip MTE tag
                int patched_regs = 0;
                for (int ri = 0; ri < 31; ri++) {
                    uintptr_t v = static_cast<uintptr_t>(uc->uc_mcontext.regs[ri]);
                    if (v > 0x100000000000UL && ((v >> 32) & 0x00FFFFFFU) == fault_hi) {
                        LOGI("DH-poison-TSD: injecting TSD buf %p into X%d (was 0x%lx)", tsd_buf, ri, v);
                        uc->uc_mcontext.regs[ri] = reinterpret_cast<uintptr_t>(tsd_buf);
                        patched_regs++;
                    }
                }

                // ── 扫描 TLS / 栈，把存储的 poison 也替换掉 ──────────────
                uintptr_t tpidr_tsd = 0;
#if defined(__aarch64__)
                asm volatile("mrs %0, tpidr_el0" : "=r"(tpidr_tsd));
#endif
                uintptr_t sp_tsd = static_cast<uintptr_t>(uc->uc_mcontext.sp);
                int mem_patched = 0;
                auto patch_range = [&](uintptr_t base_s, uintptr_t base_e) {
                    uintptr_t s = (base_s + 7u) & ~7UL;
                    uintptr_t e = base_e & ~7UL;
                    for (uintptr_t a = s; a + 8 <= e; a += 8) {
                        uintptr_t val = 0;
                        if (!safe_read_bytes(a, &val, 8)) continue;
                        if (val > 0x100000000000UL && ((val >> 32) & 0x00FFFFFFU) == fault_hi) {
                            LOGI("DH-poison-TSD: mem patch 0x%lx: 0x%lx -> %p", a, val, tsd_buf);
                            *reinterpret_cast<volatile uintptr_t*>(a) = reinterpret_cast<uintptr_t>(tsd_buf);
                            mem_patched++;
                        }
                    }
                };
                // TLS block: TPIDR_EL0 ~ TPIDR_EL0 + 8KB
                if (tpidr_tsd > 0x1000)
                    patch_range(tpidr_tsd, tpidr_tsd + 0x2000);
                // 栈帧 SP-32KB ~ SP+4KB
                if (sp_tsd > 0x8000)
                    patch_range(sp_tsd - 0x8000, sp_tsd + 0x1000);
                // FP 周围 (已知 fp=0x7fd9916da0)
                patch_range(fp > 0x200 ? fp - 0x200 : 0, fp + 0x200);
                // pthread TSD key_data 表（DexHelper 通过 pthread_setspecific 把 poison 存入该表）
                // pth_ptr = *(uintptr_t*)(tpidr_el0 + 7*8)，key_data 从 pth_ptr+0x100 开始，共 128 项 × 16 字节
                if (tpidr_tsd > 0) {
                    uintptr_t pth_ptr = 0;
                    if (safe_read_bytes(tpidr_tsd + 7 * 8, &pth_ptr, sizeof(pth_ptr)) && pth_ptr > 0x10000UL) {
                        patch_range(pth_ptr + 0x100UL, pth_ptr + 0x100UL + 128 * 16);
                    }
                }
                // ── DexHelper .data 区扫描 ─────────────────────────────────
                // 日志分析：SIGBUS X30 fallback 后第一条指令为
                //   LDR X8, [X27, #imm12]（imm12 max = 4095 → 32760 字节偏移）
                // X27/X19 = dh+0xEC000 → poison 在 DexHelper 自己的 .data 段，
                // 不在 pthread TSD 也不在栈上。扫描 callee-saved X19/X27/X28 所指区域。
                {
                    // 批量读 32KB 到本地缓冲后扫描，避免每 8 字节一个 syscall
                    auto patch_range_buf = [&](uintptr_t base) {
                        constexpr size_t CHUNK = 0x8000; // 32KB
                        static uint8_t rbuf[CHUNK];
                        struct iovec li { rbuf, CHUNK };
                        struct iovec ri { reinterpret_cast<void*>(base), CHUNK };
                        ssize_t got = syscall(__NR_process_vm_readv,
                                              syscall(SYS_getpid), &li, 1, &ri, 1, 0);
                        if (got <= 0) return;
                        size_t words = static_cast<size_t>(got) / 8;
                        for (size_t i = 0; i < words; i++) {
                            uintptr_t val;
                            __builtin_memcpy(&val, rbuf + i * 8, 8);
                            if (val > 0x100000000000UL && ((val >> 32) & 0x00FFFFFFU) == fault_hi) {
                                uintptr_t addr = base + i * 8;
                                uintptr_t replacement = reinterpret_cast<uintptr_t>(tsd_buf);
                                struct iovec wl { &replacement, 8 };
                                struct iovec wr { reinterpret_cast<void*>(addr), 8 };
                                ssize_t wn = syscall(__NR_process_vm_writev,
                                                     syscall(SYS_getpid), &wl, 1, &wr, 1, 0);
                                LOGI("DH-poison-TSD: mem patch 0x%lx: 0x%lx -> %p (writev=%zd)",
                                     addr, val, tsd_buf, wn);
                                if (wn == 8) mem_patched++;
                            }
                        }
                    };
                    // X19 callee-saved，常指向 DH TSD data 结构；X27 通常同值
                    uintptr_t x19v = static_cast<uintptr_t>(uc->uc_mcontext.regs[19]);
                    uintptr_t x27v = static_cast<uintptr_t>(uc->uc_mcontext.regs[27]);
                    uintptr_t x28v = static_cast<uintptr_t>(uc->uc_mcontext.regs[28]);
                    if (x19v > 0x10000UL && x19v < 0x800000000000UL) patch_range_buf(x19v);
                    if (x27v > 0x10000UL && x27v < 0x800000000000UL && x27v != x19v) patch_range_buf(x27v);
                    if (x28v > 0x10000UL && x28v < 0x800000000000UL) {
                        uintptr_t x28base = (x28v >= 0x200 ? x28v - 0x200 : 0) & ~7UL;
                        patch_range_buf(x28base);
                    }
                }
                // ── DexHelper .data/.bss 兜底（仅在上面还没找到时）──────────
                // dh+0xC0000 ~ dh+0x180000 分块批量扫，每块 32KB，共 ~768KB
                if (mem_patched == 0) {
                    uintptr_t dh_b = gDexHelperBiasCache;
                    if (dh_b > 0) {
                        for (uintptr_t off = 0xC0000UL; off < 0x180000UL; off += 0x8000UL) {
                            if (mem_patched > 0) break; // 找到了就停
                            // 复用上面同样的批量逻辑
                            constexpr size_t CHUNK2 = 0x8000;
                            static uint8_t rbuf2[CHUNK2];
                            uintptr_t base2 = dh_b + off;
                            struct iovec li2 { rbuf2, CHUNK2 };
                            struct iovec ri2 { reinterpret_cast<void*>(base2), CHUNK2 };
                            ssize_t got2 = syscall(__NR_process_vm_readv,
                                                   syscall(SYS_getpid), &li2, 1, &ri2, 1, 0);
                            if (got2 <= 0) continue;
                            size_t words2 = static_cast<size_t>(got2) / 8;
                            for (size_t i = 0; i < words2; i++) {
                                uintptr_t val2;
                                __builtin_memcpy(&val2, rbuf2 + i * 8, 8);
                                if (val2 > 0x100000000000UL && ((val2 >> 32) & 0x00FFFFFFU) == fault_hi) {
                                    uintptr_t addr2 = base2 + i * 8;
                                    uintptr_t rep2 = reinterpret_cast<uintptr_t>(tsd_buf);
                                    struct iovec wl2 { &rep2, 8 };
                                    struct iovec wr2 { reinterpret_cast<void*>(addr2), 8 };
                                    ssize_t wn2 = syscall(__NR_process_vm_writev,
                                                          syscall(SYS_getpid), &wl2, 1, &wr2, 1, 0);
                                    LOGI("DH-poison-TSD: DH-data patch 0x%lx: 0x%lx -> %p (writev=%zd)",
                                         addr2, val2, tsd_buf, wn2);
                                    if (wn2 == 8) mem_patched++;
                                }
                            }
                        }
                    }
                }

                LOGI("DH-poison-TSD: injected tsd_buf=%p regs_patched=%d mem_patched=%d → resuming at same PC",
                     tsd_buf, patched_regs, mem_patched);

                // ── 从同一 PC 恢复，让 libc TSD 函数用修好的 X8 完成初始化 ──────
                // 注：libc 随后会 AUTIA 我们 zero-init buf 里的指针 → SIGBUS；
                // 该 SIGBUS 由 unaligned SIGBUS 处理器捕获并返回 X30，
                // DH 仍能继续运行（见 v1.52 注释）。
                return;
            }
            fp = saved_fp;
        }
        // ── 帧链里没有 DH 帧 ──────────────────────────────────────────────
        // 场景：DexHelper 把 scudo TSD header 指针毒化成 fault_addr，
        //       真正崩溃发生在 app/mPaaS 库的 malloc 路径（调用方不在 DH VA）。
        //
        // 策略：
        //   1. 扫描 TLS（TPIDR_EL0 ± 128KB）及当前线程栈（SP ± 256KB）中
        //      存储 fault_addr 的内存位置，全部清零 → 修复 scudo TSD 结构，
        //      使后续 malloc 不再反复 fault。
        //   2. 同时把寄存器里持有 fault_addr 的也清零。
        //   3. 最后 return NULL 给 LR，让 TSD accessor 以失败返回继续执行。
        {
            // ── 读取 TPIDR_EL0（线程指针）──────────────────────────────────
            uintptr_t tpidr = 0;
#if defined(__aarch64__)
            asm volatile("mrs %0, tpidr_el0" : "=r"(tpidr));
#endif
            // ── 扫描并清零内存中所有毒指针值 ──────────────────────────────
            // 注意：fault_addr 是"基址+偏移"访问的结果（如 0x11100000004），
            //       而内存中存储的是"基址"本身（如 0x11100000000）。
            //       策略：清零所有满足条件的值：
            //         (a) val == fault_addr（直接命中）
            //         (b) (val & ~0xFFUL) == (fault_addr & ~0xFFUL)（同一毒结构体字段）
            //         (c) val > 0x1000000000UL（> 16GB，明显是毒指针）
            //       扫描范围：TPIDR_EL0 ± 64KB + SP ± 64KB
            int mem_fixed = 0;
            uintptr_t poison_base = fault_addr & ~0xFFUL;  // 毒指针基址（取低 8 位为 0）
            auto scan_range = [&](uintptr_t base, uintptr_t end_addr) {
                uintptr_t start = (base + 7u) & ~7UL;
                uintptr_t end2  = end_addr  & ~7UL;
                if (start >= end2) return;
                for (uintptr_t addr = start; addr + 8 <= end2; addr += 8) {
                    uintptr_t val = 0;
                    if (!safe_read_bytes(addr, &val, sizeof(val))) continue;
                    // 检查是否是毒指针（同一结构体内任意字段，或超 16GB 的异常指针）
                    bool is_poison = (val == fault_addr)
                        || ((val & ~0xFFUL) == poison_base && val > 0x1000000000UL)
                        || (val > 0x1000000000UL && (val >> 32) == (fault_addr >> 32));
                    if (is_poison) {
                        *reinterpret_cast<volatile uintptr_t*>(addr) = 0UL;
                        mem_fixed++;
                    }
                }
            };
            // ── TPIDR_EL0 ± 64KB （TLS block）
            if (tpidr > 0x10000UL)
                scan_range(tpidr - 0x10000UL, tpidr + 0x10000UL);
            else if (tpidr > 0)
                scan_range(tpidr, tpidr + 0x10000UL);
            // ── 当前 SP ± 64KB（栈帧）
            uintptr_t sp_now = static_cast<uintptr_t>(uc->uc_mcontext.sp);
            if (sp_now > 0x10000UL)
                scan_range(sp_now - 0x10000UL, sp_now + 0x10000UL);
            // ── pthread_internal_t → key_data（存储 scudo TSD 指针的精确位置）
            // Android bionic ARM64: TPIDR_EL0[slot7] = &pthread_internal_t
            // TLS_SLOT_THREAD_ID = 7, key_data 在 pthread_internal_t 偏移 ~0x100
            if (tpidr > 0) {
                uintptr_t pth_ptr = 0;
                if (safe_read_bytes(tpidr + 7 * 8, &pth_ptr, sizeof(pth_ptr)) && pth_ptr > 0x10000UL) {
                    // key_data 数组：128 个 key * 16 bytes = 2048 bytes，从偏移 0x100 开始扫
                    scan_range(pth_ptr + 0x100UL, pth_ptr + 0x100UL + 128 * 16);
                    LOGI("DH-poison-TSD: pthread_internal_t=0x%lx, key_data scanned", pth_ptr);
                }
            }
            LOGI("DH-poison-TSD: scanned TLS/stack/pthread, zeroed %d locs of 0x%lx base=0x%lx (tpidr=0x%lx)",
                 mem_fixed, fault_addr, poison_base, tpidr);

            // ── 清零寄存器中持有毒指针的项 ──────────────────────────────
            int poison_reg = -1;
            for (int i = 0; i < 30; i++) {
                uintptr_t v = static_cast<uintptr_t>(uc->uc_mcontext.regs[i]);
#if defined(__aarch64__)
                {
                    register uintptr_t _r asm("x0") = v;
                    asm volatile(".inst 0xDAC143E0\n" : "+r"(_r));  // XPACI X0
                    v = _r;
                }
#endif
                if (v == fault_addr) {
                    if (poison_reg < 0) poison_reg = i;
                    uc->uc_mcontext.regs[i] = 0;
                }
            }

            // ── return NULL 给 LR，让 scudo TSD accessor 以失败返回 ──────
            // 注意：若 LR == PC（会导致无限循环），沿帧链找上一层返回地址。
            uintptr_t outside_lr = static_cast<uintptr_t>(uc->uc_mcontext.regs[30]);
#if defined(__aarch64__)
            {
                register uintptr_t _r asm("x0") = outside_lr;
                asm volatile(".inst 0xDAC143E0\n" : "+r"(_r));  // XPACI X0
                outside_lr = _r;
            }
#endif
            // 若 LR == PC，往上爬帧链找第一个不等于 PC 的 LR
            if (outside_lr == pc || outside_lr < 0x10000UL) {
                uintptr_t walk_fp = static_cast<uintptr_t>(uc->uc_mcontext.regs[29]);
                for (int d = 0; d < 8; ++d) {
                    if (walk_fp < 0x10000UL || (walk_fp & 7u) != 0) break;
                    uintptr_t sfp = 0, slr = 0;
                    if (!safe_read_bytes(walk_fp,     &sfp, sizeof(sfp))) break;
                    if (!safe_read_bytes(walk_fp + 8, &slr, sizeof(slr))) break;
#if defined(__aarch64__)
                    {
                        register uintptr_t _r asm("x0") = slr;
                        asm volatile(".inst 0xDAC143E0\n" : "+r"(_r));  // XPACI X0
                        slr = _r;
                    }
#endif
                    if (slr > 0x10000UL && slr != pc) {
                        outside_lr = slr;
                        LOGI("DH-poison-TSD: LR==PC, walked frame[%d] lr=0x%lx", d, outside_lr);
                        break;
                    }
                    walk_fp = sfp;
                }
            }
            if (outside_lr > 0x10000UL && outside_lr != pc) {
                LOGI("DH-poison-TSD: no DH frame, poison_reg=%d mem_fixed=%d, return NULL to lr=0x%lx",
                     poison_reg, mem_fixed, outside_lr);
                uc->uc_mcontext.pc      = outside_lr;
                uc->uc_mcontext.regs[0] = 0;
                return;
            }
        }
        LOGI("DH-poison-TSD: no DH frame found in chain, forwarding");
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
            // ── AUTIASP probe SIGSEGV：转发给 DexHelper 自己的 SIGSEGV handler ──
            // DexHelper 流程：sigaction(SIGSEGV, DH+0x47e08) → AUTIASP;RET with LR=0x10
            // 非 Xposed：AUTIASP(ok) → RET → 0x10 → SIGSEGV → DH handler → 继续
            // 有 Xposed：AUTIASP(SIGILL) → 我们 patch→XPACI → RET → 0x10 → SIGSEGV
            // 策略：AUTIASP 已触发时把此 SIGSEGV 转发给 DH 自己的 handler，
            //       让 DH 认为 "probe 正常"，继续初始化，不触发 kill。
            // DH 的 handler 可能返回后不修改 pc，导致第二次 SIGSEGV（由 DH 新注册
            // 的第二个 handler 处理并设置继续地址）。允许最多 kMaxDhProbeForwards 次转发。
            static constexpr int kMaxDhProbeForwards = 8;
            if (gAutiaspFiredInDH && gDhSigsegvBlocked.load() && gMainSuicideTries == 0
                && gDhProbeForwardCount < kMaxDhProbeForwards) {
                uintptr_t dh_h = (gDhOwnSigsegv.sa_flags & SA_SIGINFO)
                    ? reinterpret_cast<uintptr_t>(gDhOwnSigsegv.sa_sigaction)
                    : reinterpret_cast<uintptr_t>(gDhOwnSigsegv.sa_handler);
                uintptr_t dh = gDexHelperBiasCache;
                bool in_dh = (dh != 0 && dh_h >= dh && dh_h < dh + 0x200000UL);
                if (in_dh && dh_h > 0x10000UL) {
                    // 在第一次转发前，打印 DH probe 相关数据用于诊断
                    // DH+0x47e18: CBNZ W8, DH+0x47e34
                    //   W8 = *(DH+0xf2fd0)：由 maps 扫描结果设置，扫描到干净环境=1
                    //   W8 == 0 → 扫描未通过/安装 SIG_DFL(DH+0xf2fb0.sa_handler) → 进程死亡
                    //   W8 != 0 → 扫描通过 → call DH+0x2b3d0(DH+0xf2fd8, 1) → 继续初始化
                    // 注意：DH+0xf2fd0 应由 DH 自己的 maps 扫描设置（fgets passthrough 修复后）
                    if (gDhProbeForwardCount == 0) {
                        static constexpr uintptr_t kDHDetFlagOff    = 0xf2fd0UL;
                        static constexpr uintptr_t kDHHandler2PtrOff = 0xf2fb0UL;
                        static constexpr uintptr_t kDHJmpBufOff     = 0xf2fd8UL;
                        volatile uint32_t *dflag =
                            reinterpret_cast<volatile uint32_t*>(dh + kDHDetFlagOff);
                        volatile uintptr_t *h2ptr =
                            reinterpret_cast<volatile uintptr_t*>(dh + kDHHandler2PtrOff);
                        volatile uint64_t *jbuf =
                            reinterpret_cast<volatile uint64_t*>(dh + kDHJmpBufOff);
                        LOGI("DH probe state: flag=0x%x h2ptr=0x%lx jbuf[11(lr)]=0x%lx jbuf[12(sp)]=0x%lx",
                             (uint32_t)*dflag, (uintptr_t)*h2ptr,
                             (uintptr_t)jbuf[11], (uintptr_t)jbuf[12]);
                        // ── 修复：某些 maps 扫描路径（DH+0x43994）设置了 jmpbuf 但
                        //   没有设置 flag。此时 flag=0 → DH handler 会安装 SIG_DFL 杀死进程。
                        //   判断条件：flag=0 AND jbuf[11] 非零（已设置续执行地址）
                        //   修复：强制设 flag=1，让 DH handler 走 "probe 通过" 路径。
                        if (*dflag == 0 && jbuf[11] != 0) {
                            LOGI("DH probe: flag=0 but jmpbuf valid (jbuf[11]=0x%lx) → force flag=1",
                                 (uintptr_t)jbuf[11]);
                            *dflag = 1;
                        }
                        // ── probe-2 修复 v1.50 ──────────────────────────────────
                        // 解密 binary 分析结论（DexHelper_decrypted.so）：
                        //   DH+0x47e44 = 真正的 probe 检测函数：
                        //     1. 设置 DH+0xf2fd0 = 1（dflag）
                        //     2. 调用 sigsetjmp(DH+0xf2fd8, 1)（PLT fcn.0002d150）
                        //     3. 访问 ELF header → probe-1 ACCERR
                        //     4. 返回时（DH+0x47ee8）**清零 DH+0xf2fd0 = 0**
                        //   DH+0x47e08 = SIGSEGV handler：
                        //     dflag!=0 → siglongjmp(DH+0xf2fd8, 1)
                        //     dflag==0 → sigaction(SIGSEGV, old_sa at DH+0xf2fb0) → 恢复旧 handler
                        //   DH+0x2b3d0 = 标准 libc siglongjmp 的 PLT stub（非自定义加密）
                        //   h2ptr(DH+0xf2fb0) = old_sa 存储位置（由 DexHelper sigaction 保存）
                        //
                        // v1.49 crash 根因：h2ptr=0 路径设 gDhProbeForwardCount=1，siglongjmp
                        //   后 DH+0x47e44 清零 dflag=0，gAutiaspFiredInDH 未清。14ms 后再次
                        //   SIGSEGV（新 probe 或 DH 内部）→ 进入 "forward#1" 路径 →
                        //   DH+0x47e08 被调用 dflag=0 → 安装 SIG_DFL(DH+0xf2fb0) → kill。
                        //
                        // 修复策略：
                        //   1. 确保 dflag=1（已做）
                        //   2. 改为通过 ucontext 跳到 DH+0x47e08（让 DH 自己调 siglongjmp）
                        //   3. 清除 gAutiaspFiredInDH 和 gDhProbeForwardCount，防止 probe 结束后
                        //      的 SIGSEGV 被错误转发给 DH+0x47e08（届时 dflag=0 → SIG_DFL install）
                        {
                            static constexpr uintptr_t kDHSigsegvHandlerOff = 0x47e08UL;
                            uintptr_t dh_handler = dh + kDHSigsegvHandlerOff;
                            LOGI("DH probe v1.50: dflag=%u h2ptr=0x%lx → redirect to DH+0x47e08"
                                 " via ucontext (DH handles siglongjmp); clearing AUTIASP state",
                                 (uint32_t)*dflag, (uintptr_t)*h2ptr);
                            // 释放 DexHelper 门（先 unhook）
                            unhook_pthread_create();
                            gDexLoading.store(false, std::memory_order_release);
                            LOGI("AUTIASP-probe: DexHelper gate released (v1.50 path)");
                            // 提升主线程调度优先级
                            {
                                struct sched_param sp_rr{};
                                sp_rr.sched_priority = 1;
                                int r = ::sched_setscheduler(0, SCHED_RR, &sp_rr);
                                if (r != 0) ::setpriority(PRIO_PROCESS, 0, -15);
                                cpu_set_t big;
                                CPU_ZERO(&big);
                                for (int _c = 4; _c <= 7; _c++) CPU_SET(_c, &big);
                                int ra = ::sched_setaffinity(0, sizeof(big), &big);
                                if (ra != 0) {
                                    CPU_ZERO(&big);
                                    for (int _c = 0; _c < 8; _c++) CPU_SET(_c, &big);
                                    ::sched_setaffinity(0, sizeof(big), &big);
                                }
                                LOGI("AUTIASP-probe (v1.50): main thread SCHED_RR+big-core set");
                            }
                            // 持续将所有线程推到大核（15s 覆盖解密窗口）
                            ::pthread_create(nullptr, nullptr, [](void*) -> void* {
                                cpu_set_t big;
                                CPU_ZERO(&big);
                                for (int c = 4; c <= 7; c++) CPU_SET(c, &big);
                                for (int iter = 0; iter < 300; iter++) {
                                    DIR *td = opendir("/proc/self/task");
                                    if (td) {
                                        struct dirent *e;
                                        while ((e = readdir(td)) != nullptr) {
                                            if (e->d_name[0] == '.') continue;
                                            pid_t tid2 = (pid_t)atoi(e->d_name);
                                            if (tid2 > 0) ::sched_setaffinity(tid2, sizeof(big), &big);
                                        }
                                        closedir(td);
                                    }
                                    struct timespec ts{0, 50'000'000};
                                    nanosleep(&ts, nullptr);
                                }
                                return nullptr;
                            }, nullptr);
                            // ── 关键：清除 AUTIASP 状态，防止 siglongjmp 后的 SIGSEGV 被
                            //   错误转发（DH+0x47e44 返回时会清零 dflag，转发后 DH+0x47e08
                            //   会安装 SIG_DFL 导致 kill 且无 HANDLER-ENTER）
                            gAutiaspFiredInDH    = false;
                            gDhProbeForwardCount = 0;
                            // 跳到 DH+0x47e08：它检查 dflag（=1）→ 调 siglongjmp(DH+0xf2fd8, 1)
                            // → 返回 DH+0x47e44（retval=1）→ probe 通过，继续初始化
                            uc->uc_mcontext.pc = dh_handler;
                            return;
                        }
                    }
                    // ── dflag=0 防护（v1.50）────────────────────────────────────
                    // 若 dflag=0（两次 probe 间隙、DH+0x47e44 已清零），转发给 DH+0x47e08
                    // 会触发安装 SIG_DFL(DH+0xf2fb0) 的 kill 路径。此时不转发。
                    {
                        static constexpr uintptr_t kDHDetFlagOff2 = 0xf2fd0UL;
                        volatile uint32_t *dflag2 =
                            reinterpret_cast<volatile uint32_t*>(dh + kDHDetFlagOff2);
                        if (*dflag2 == 0) {
                            LOGI("AUTIASP-probe forward#%d: dflag=0 (between probes) → skip forward,"
                                 " clear AUTIASP state to avoid SIG_DFL install",
                                 gDhProbeForwardCount);
                            gAutiaspFiredInDH    = false;
                            gDhProbeForwardCount = 0;
                            return;  // signal 保持原 pc，让系统正常处理（不会 re-deliver probe-2）
                        }
                    }
                    uintptr_t pc_before = static_cast<uintptr_t>(uc->uc_mcontext.pc);
                    LOGI("AUTIASP-probe SIGSEGV pc=0x%lx: forward#%d to DH handler=DH+0x%lx",
                         pc, gDhProbeForwardCount, dh_h - dh);
                    // ── 在 siglongjmp 前释放 DexHelper 门 ───────────────────────
                    // AUTIASP probe 通过 → DH 进入 DEX 解密阶段，需要 worker 线程协作。
                    // 若不释放，DH 的多线程 DEX 解密 worker 被 dex_thread_wrapper 阻塞，
                    // 主线程忙等 worker → 100% CPU 自旋 → ANR（"failed to complete startup"）。
                    // 注：DH worker 解密 DEX 在前，ART hook 在后；解密阶段释放是安全的。
                    unhook_pthread_create();
                    gDexLoading.store(false, std::memory_order_release);
                    LOGI("AUTIASP-probe: DexHelper gate released (workers unblocked for decryption)");
                    // ── DH 即将开始解密 ~100MB DEX，提升主线程优先级确保在大核上运行 ──
                    // CGB DH 在主线程同步解密 DEX（无 pthread worker），解密需 ~14s。
                    // bgAnr=true 时 MIUI 把主线程限制在小核；必须强制 SCHED_RR + 大核亲和性。
                    // SM8650 (Snapdragon 8 Gen 3) 大核：Core 4-7 (A720×3 + X4)。
                    {
                        // 1. SCHED_RR + 最高优先级，绕过 MIUI bgAnr 节流
                        struct sched_param sp_rr{};
                        sp_rr.sched_priority = sched_get_priority_max(SCHED_RR);
                        int r = ::sched_setscheduler(0, SCHED_RR, &sp_rr);
                        if (r == 0) {
                            LOGI("AUTIASP-probe: main thread → SCHED_RR pri=%d", sp_rr.sched_priority);
                        } else {
                            // fallback: nice -15 (接近实时，不超过音频 nice -16)
                            ::setpriority(PRIO_PROCESS, 0, -15);
                            LOGI("AUTIASP-probe: SCHED_RR failed (%s), fallback nice -15", strerror(errno));
                        }
                        // 2. 绑定大核 (Core 4-7)：SM8650 prime+perf 核在 CPU 4-7
                        cpu_set_t cpus;
                        CPU_ZERO(&cpus);
                        for (int c = 4; c <= 7; c++) CPU_SET(c, &cpus);
                        int ra = ::sched_setaffinity(0, sizeof(cpus), &cpus);
                        if (ra == 0) {
                            LOGI("AUTIASP-probe: main thread pinned to CPU 4-7 (big cores)");
                        } else {
                            // fallback: 允许所有核（至少去掉小核限制）
                            CPU_ZERO(&cpus);
                            for (int c = 0; c < 8; c++) CPU_SET(c, &cpus);
                            ::sched_setaffinity(0, sizeof(cpus), &cpus);
                            LOGI("AUTIASP-probe: big-core affinity failed (%s), restored all cores", strerror(errno));
                        }
                        // ── 持续将所有线程（含 DH clone() worker）推到大核 ──
                        // DexHelper 可能通过 clone() 创建 worker 线程（不经过 pthread_create），
                        // 这些线程在创建时继承旧的亲和性（可能是小核）。
                        // 启动一个后台监控线程，每 50ms 对所有任务设置大核亲和性，
                        // 持续 15 秒覆盖解密窗口。
                        ::pthread_create(nullptr, nullptr, [](void*) -> void* {
                            cpu_set_t big;
                            CPU_ZERO(&big);
                            for (int c = 4; c <= 7; c++) CPU_SET(c, &big);
                            for (int iter = 0; iter < 300; iter++) {   // 300 × 50ms = 15s
                                DIR *td = opendir("/proc/self/task");
                                if (td) {
                                    struct dirent *e;
                                    while ((e = readdir(td)) != nullptr) {
                                        if (e->d_name[0] == '.') continue;
                                        pid_t tid = (pid_t)atoi(e->d_name);
                                        if (tid > 0) ::sched_setaffinity(tid, sizeof(big), &big);
                                    }
                                    closedir(td);
                                }
                                struct timespec ts{0, 50'000'000};  // 50ms
                                nanosleep(&ts, nullptr);
                            }
                            return nullptr;
                        }, nullptr);
                    }
                    gDhProbeForwardCount++;
                    if (gDhOwnSigsegv.sa_flags & SA_SIGINFO) {
                        gDhOwnSigsegv.sa_sigaction(sig, info, uctx);
                    } else {
                        gDhOwnSigsegv.sa_handler(sig);
                    }
                    uintptr_t pc_after = static_cast<uintptr_t>(uc->uc_mcontext.pc);
                    if (pc_after > 0x10000UL && pc_after != pc_before) {
                        // DH handler 设置了合法继续地址 → 转发完成，清除 probe 状态
                        LOGI("DH probe complete: pc=0x%lx (was 0x%lx), probe done", pc_after, pc_before);
                        gAutiaspFiredInDH = false;
                        gDhProbeForwardCount = 0;
                    } else {
                        LOGI("DH handler didn't set pc (pc=0x%lx), next SIGSEGV will forward#%d",
                             pc_after, gDhProbeForwardCount);
                    }
                    return;
                }
            }
            // 主线程自毁会把 SP/LR 清零。不改 DexHelper 代码（改了会被 syscall SIGKILL）。
            // 先回到检测分支的另一侧，让 JNI_OnLoad 把真正的 Application 解出来。
            if (try_continue_past_inline_suicide(uc, fault_addr)) {
                unhook_pthread_create();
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
                LOGI("SecNeo null-deref: fault=0x%lx pc=0x%lx lr=0x%lx x0=0x%lx x1=0x%lx x8=0x%lx x27=0x%lx -> try recovery",
                     fault_addr, pc, lr,
                     static_cast<uintptr_t>(uc->uc_mcontext.regs[0]),
                     static_cast<uintptr_t>(uc->uc_mcontext.regs[1]),
                     static_cast<uintptr_t>(uc->uc_mcontext.regs[8]),
                     static_cast<uintptr_t>(uc->uc_mcontext.regs[27]));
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
    // 3) 主线程：SIGBUS bypass 后 cont 重定向失败（假 X20 结构不完整），
    //    此时 PC 在 DexHelper 范围内、gMainSuicideTries > 0 → fallback 到 JNI_OnLoad 返回。
    if (info->si_code == SEGV_ACCERR) {
        uintptr_t dh_bias = gDexHelperBiasCache;
        if (dh_bias == 0) dh_bias = so_bias(kDexHelperSo);
        bool pc_in_dh = (dh_bias != 0 && pc >= dh_bias && pc < dh_bias + 0x200000UL);
        bool fault_in_dh = (dh_bias != 0 && fault_addr >= dh_bias && fault_addr < dh_bias + 0x200000UL);
        if ((pc_in_dh || fault_in_dh) && !is_main) {
            // 非主线程：检测栈溢出自杀 → patch 后重试（不退出线程，让它正常返回）
            uintptr_t sp_now = static_cast<uintptr_t>(uc->uc_mcontext.sp);
            bool stack_guard_hit_nm = (fault_addr > 0x10000UL && sp_now > 0x10000UL &&
                                       fault_addr < sp_now && (sp_now - fault_addr) < 0x10000UL);
            if (stack_guard_hit_nm && pc_in_dh) {
                uintptr_t pg = pc & ~0xFFFUL;
                bool mp_ok = false;
                if (gOrigMprotectFwd)
                    mp_ok = (gOrigMprotectFwd(reinterpret_cast<void*>(pg), 0x2000,
                                              PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
                else
                    mp_ok = (::mprotect(reinterpret_cast<void*>(pg), 0x2000,
                                        PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
                if (mp_ok) {
                    uint32_t *code = reinterpret_cast<uint32_t*>(pc);
                    code[0] = 0xD2800000u;  // MOV X0, #0
                    code[1] = 0xD65F03C0u;  // RET
                    __builtin___clear_cache(reinterpret_cast<char*>(pc),
                                            reinterpret_cast<char*>(pc) + 8);
                    LOGI("DexHelper suicide patch (non-main): pc=0x%lx", pc);
                    return;
                }
            }
            LOGI("DexHelper ACCERR intercepted: pc=0x%lx fault=0x%lx pc_in=%d fault_in=%d -> thread exit",
                 pc, fault_addr, (int)pc_in_dh, (int)fault_in_dh);
            syscall(SYS_exit, 0);
            __builtin_unreachable();
        }
        // 主线程：PC 在 DexHelper 且 SIGBUS bypass 已尝试过
        if (pc_in_dh && is_main && gMainSuicideTries > 0) {
            // ── 检测 DexHelper 栈溢出自杀函数 ────────────────────────────────
            // 特征：fault_addr ≈ SP（触碰栈 guard page，故意通过 STP [SP, #-N]! 分配超大帧）
            uintptr_t sp_now = static_cast<uintptr_t>(uc->uc_mcontext.sp);
            bool stack_guard_hit = (fault_addr > 0x10000UL && sp_now > 0x10000UL &&
                                    fault_addr < sp_now && (sp_now - fault_addr) < 0x10000UL);
            // ── 检测到 DexHelper 自杀 → patch + JNI_OnLoad 双保险 ───────────
            // 策略：先 patch 该函数为 RET（阻止栈溢出），
            //        再立即从 JNI_OnLoad 返回（避免 caller 因 noreturn 假设导致状态损坏）。
            // 这样既阻断了自杀，又把控制权还给 ART，不让 DexHelper 继续在破损栈上执行。
            if (stack_guard_hit || (gMainSuicideTries >= 2 && pc_in_dh)) {
                LOGI("DexHelper stack-overflow suicide: pc=0x%lx fault=0x%lx sp=0x%lx tries=%d -> patch",
                     pc, fault_addr, sp_now, gMainSuicideTries);
                // 1. Patch 该自杀函数为 MOV X0,0; RET（防止栈溢出，让调用者得到"未 hook"结果）
                uintptr_t pg = pc & ~0xFFFUL;
                bool mp_ok = false;
                if (gOrigMprotectFwd)
                    mp_ok = (gOrigMprotectFwd(reinterpret_cast<void*>(pg), 0x2000,
                                              PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
                else
                    mp_ok = (::mprotect(reinterpret_cast<void*>(pg), 0x2000,
                                        PROT_READ | PROT_WRITE | PROT_EXEC) == 0);
                if (mp_ok) {
                    uint32_t *code = reinterpret_cast<uint32_t*>(pc);
                    code[0] = 0xD2800000u;  // MOV X0, #0
                    code[1] = 0xD65F03C0u;  // RET
                    __builtin___clear_cache(reinterpret_cast<char*>(pc),
                                            reinterpret_cast<char*>(pc) + 8);
                    LOGI("DexHelper suicide patch: pc=0x%lx written MOV X0,0; RET", pc);
                }
                // 2. 优先尝试 JNI_OnLoad 路径（JNI_OnLoad 阶段适用）
                if (try_return_from_jni_onload(uc)) {
                    ++gMainSuicideTries;
                    return;
                }
                if (try_resume_main_after_suicide(uc, fault_addr)) {
                    ++gMainSuicideTries;
                    return;
                }
                // 3. JNI 路径不可用（app 运行时 watchdog）——
                //    patch 已写入，直接 return 让 CPU retry 被 patch 的指令（MOV X0,0;RET）。
                //    不要 fall-through 到 forward_to_original，否则进程会被系统 crash handler 杀死。
                if (mp_ok) {
                    LOGI("DexHelper suicide patch done (runtime watchdog), retry patched instruction pc=0x%lx", pc);
                    ++gMainSuicideTries;
                    return;
                }
                // patch 失败：设 PC=LR 强制返回（以 X0=0 返回给调用者）
                {
                    uintptr_t lr = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[30]));
                    if (lr > 0x10000UL && (lr & 3) == 0) {
                        LOGI("DexHelper suicide patch failed, forcing return to LR=0x%lx", lr);
                        uc->uc_mcontext.pc = lr;
                        uc->uc_mcontext.regs[0] = 0;
                        ++gMainSuicideTries;
                        return;
                    }
                }
                // 最后手段：park 主线程，不让进程死亡
                LOGI("DexHelper suicide patch+LR all failed, parking main thread pc=0x%lx", pc);
                ++gMainSuicideTries;
                uc->uc_mcontext.pc = reinterpret_cast<uintptr_t>(&youzeng_main_suicide_park);
                uc->uc_mcontext.regs[30] = reinterpret_cast<uintptr_t>(&youzeng_main_suicide_park);
                return;
            }
            // ── cont redirect 失败 → fallback：直接从 JNI_OnLoad 返回 JNI_VERSION_1_6
            LOGI("DexHelper ACCERR in main: pc=0x%lx fault=0x%lx tries=%d -> fallback JNI_OnLoad return",
                 pc, fault_addr, gMainSuicideTries);
            if (try_return_from_jni_onload(uc)) {
                ++gMainSuicideTries;
                return;
            }
            if (try_resume_main_after_suicide(uc, fault_addr)) {
                ++gMainSuicideTries;
                return;
            }
            // 所有 JNI 路径失败：pc_in_dh 情况下不 forward，直接 park 主线程保住进程
            LOGI("DexHelper ACCERR in main: all fallbacks failed, parking main thread pc=0x%lx", pc);
            ++gMainSuicideTries;
            uc->uc_mcontext.pc = reinterpret_cast<uintptr_t>(&youzeng_main_suicide_park);
            uc->uc_mcontext.regs[30] = reinterpret_cast<uintptr_t>(&youzeng_main_suicide_park);
            return;
        }
        // ─── v1.53: DH 通过非 DH 代码（如 libc）触发栈溢出（pc 不在 DH 范围）────
        // 特征：PC 在 libc 等第三方库，fault ≈ SP（触碰栈 guard page）
        // DH DEX 解密占用约 8MB 栈后，调用 libc 函数因再分配少量栈即触碰 guard page。
        // 策略：
        //   1. 先 patch 触发溢出的 libc 函数为 MOV X0,0;RET（防止反复触发）
        //   2. 从 FP 链向上回溯，跳到距 guard page ≥ 4KB 的帧，以安全 SP 返回。
        //      （DH 解密占 8MB 递归栈；从 smasher FP 仅需少数帧即可到达 4KB 安全区）
        if (is_main && gDexHelperBiasCache != 0) {
            uintptr_t sp_now = static_cast<uintptr_t>(uc->uc_mcontext.sp);
            // fault ≤ sp_now 且差值 < 9MB → 大栈帧分配触碰 guard page
            bool stack_guard_hit2 = (fault_addr > 0x10000UL && sp_now > 0x10000UL
                                     && fault_addr <= sp_now
                                     && (sp_now - fault_addr) < 0x900000UL
                                     && fault_addr < 0x800000000000UL);
            if (stack_guard_hit2) {
                uintptr_t live_fp2 = untag_ptr(static_cast<uintptr_t>(uc->uc_mcontext.regs[29]));
                LOGI("ACCERR stack-smash (pc not in DH): pc=0x%lx fault=0x%lx sp=0x%lx fp=0x%lx",
                     pc, fault_addr, sp_now, live_fp2);

                // ── FP 链向上找距 guard page ≥ 4KB 的帧 ─────────────────────────
                // 安全高度：仅需 4KB（比 2MB 更宽松）：
                //   - DH 递归每帧约 1-32KB；从 smasher FP 仅需少数步即可超越 4KB
                //   - 恢复后，DH 的 epilogue 序列 (LDP+ADD SP+RET) 不额外分配栈，
                //     递归返回过程会逐步恢复 SP
                // FP 应在 SP 上方（调用者的帧，尚未被大分配破坏）
                // 安全高度：距 guard page ≥ 4KB
                uintptr_t safe_height3 = fault_addr + 0x1000UL;
                LOGI("ACCERR stack-smash: begin frame walk fp=0x%lx safe_h=0x%lx",
                     live_fp2, safe_height3);
                if (live_fp2 > sp_now && live_fp2 > 0x10000UL && (live_fp2 & 7) == 0) {
                    uintptr_t fp3 = live_fp2;
                    uintptr_t dh3 = gDexHelperBiasCache;

                    // 两路候选：优先 in-DH 帧，备选第一个合法帧
                    struct FrameCandidate {
                        bool valid = false;
                        uintptr_t pc = 0;
                        uintptr_t sp = 0;
                        uintptr_t fp = 0;
                        bool in_dh = false;
                        int depth = 0;
                    };
                    FrameCandidate best_dh;    // 首个 safe + LR in DH
                    FrameCandidate best_any;   // 首个 safe + 任意合法 LR

                    for (int depth3 = 0; depth3 < 256; ++depth3) {
                        uint64_t pair3[2]{};
                        if (!safe_read_bytes(fp3, pair3, sizeof(pair3))) break;
                        uintptr_t saved_fp3 = untag_ptr((uintptr_t)pair3[0]);
                        uintptr_t raw_lr3   = (uintptr_t)pair3[1];
                        uintptr_t stripped3 = raw_lr3;
#if defined(__aarch64__)
                        { register uintptr_t _r asm("x0") = raw_lr3;
                          asm volatile(".inst 0xDAC143E0\n" : "+r"(_r));  // XPACI X0
                          stripped3 = _r; }
#endif
                        bool in_dh3 = (dh3 != 0 && stripped3 >= dh3 && stripped3 < dh3 + 0x200000UL);
                        bool safe3  = (fp3 >= safe_height3);

                        // 记录每个安全帧（前 20 个）
                        if (safe3 && depth3 < 20) {
                            LOGI("ACCERR frame[%d]: fp=0x%lx lr=0x%lx in_dh=%d",
                                 depth3, fp3, stripped3, (int)in_dh3);
                        }

                        if (safe3 && stripped3 > 0x10000UL && (stripped3 & 3) == 0
                            && stripped3 != pc && !addr_in_self(stripped3)) {
                            uintptr_t new_fp3 = untag_ptr(static_cast<uintptr_t>(pair3[0]));
                            FrameCandidate cand;
                            cand.valid  = true;
                            cand.pc     = stripped3;
                            cand.sp     = fp3 + 16;
                            cand.fp     = new_fp3;
                            cand.in_dh  = in_dh3;
                            cand.depth  = depth3;

                            if (!best_any.valid) best_any = cand;
                            if (in_dh3 && !best_dh.valid) best_dh = cand;
                        }

                        // saved_fp 必须向上（高地址）且在 32MB 范围内
                        if ((saved_fp3 & 7) != 0 || saved_fp3 <= fp3
                            || saved_fp3 > fp3 + 0x2000000UL) break;
                        fp3 = saved_fp3;
                    }

                    // 优先 DH 帧（确保跳回 DH 代码继续初始化），无则用第一个合法帧
                    FrameCandidate& chosen = best_dh.valid ? best_dh : best_any;
                    if (chosen.valid) {
                        LOGI("ACCERR stack-smash: jump depth=%d lr=0x%lx (DH+0x%lx in_dh=%d) sp=0x%lx fp=0x%lx [dh_cand=%d any_cand=%d]",
                             chosen.depth, chosen.pc,
                             chosen.in_dh ? (chosen.pc - dh3) : 0UL,
                             (int)chosen.in_dh,
                             chosen.sp, chosen.fp,
                             (int)best_dh.valid, (int)best_any.valid);
                        uc->uc_mcontext.pc       = chosen.pc;
                        uc->uc_mcontext.regs[0]  = 0;
                        uc->uc_mcontext.sp       = chosen.sp;
                        uc->uc_mcontext.regs[29] = chosen.fp;
                        ++gMainSuicideTries;
                        return;
                    }
                    LOGI("ACCERR stack-smash: no valid LR in 256 frames, falling through");
                }
            }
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
    // 同时检测是否为模块自身进程（com.youzeng），若是则跳过所有信号拦截。
    // com.youzeng 进程不需要 DexHelper bypass：安装 SIGABRT handler 反而会把
    // ART 正常发出的 SIGABRT 重新投递（bypass_active/dh_external 均为 false），
    // 导致设置页闪退。bangcle_ctor() 已对 com.youzeng 提前 return，但
    // install_sigsegv_handler() 还可能经由其他路径（如 Zygote 继承后再次进入）被调用，
    // 此处加一道保险。
    {
        char cbuf[256] = {};
        int cfd = open("/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
        if (cfd >= 0) {
            ssize_t cn = read(cfd, cbuf, sizeof(cbuf) - 1);
            close(cfd);
            // null 字节替换成空格，方便 strstr
            for (ssize_t ci = 0; ci < cn; ++ci) {
                if (cbuf[ci] == '\0') cbuf[ci] = ' ';
            }
            // 模块自身进程
            if (std::strstr(cbuf, "com.youzeng") != nullptr) {
                LOGI("skip signal handler install: module process");
                return false;
            }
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
    // NOTE: DexHelper detection function (DH+0xa6b90) is patched to MOV X0,0;RET
    // in the mprotect hook (kCGBSuicideFnOffsets) when the DexHelper page is decrypted.
    if (gSigInstalled) return true;

    // ── 注册备用信号栈（256KB）──────────────────────────────────────────────
    // SA_ONSTACK 在主线程栈耗尽时依然需要有备用栈才能运行。
    // bionic 给每个线程只分配 SIGSTKSZ=8192 字节的默认备用栈，
    // 我们的信号处理器（含 LOGI + mprotect 调用）需要更多空间。
    // gSigAltStackBuf 是全局对齐 16 字节的数组（AArch64 要求）。
    extern char gSigAltStackBuf[256 * 1024];
    {
        stack_t ss{};
        ss.ss_sp    = gSigAltStackBuf;
        ss.ss_size  = 256 * 1024;
        ss.ss_flags = 0;
        if (sigaltstack(&ss, nullptr) != 0) {
            LOGW("sigaltstack(256KB) failed: %s", strerror(errno));
        } else {
            LOGI("sigaltstack(256KB) registered at %p", gSigAltStackBuf);
        }
    }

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
    // ─── SIGABRT handler：拦截 DexHelper watchdog 的 SIGABRT ─────────────────
    // DexHelper 有多种 SIGABRT 路径：
    //   • watchdog 线程 sigqueue() → si_code = SI_QUEUE (-1)
    //   • 其他线程 tgkill(main) → si_code = SI_TKILL (-6)
    //   • kill(getpid()) → si_code = SI_USER (0)
    //   • __stack_chk_fail → abort() → rt_tgsigqueueinfo → si_code = SI_QUEUE (-1)
    //
    // 拦截策略（双重条件）：
    //   1. gMainSuicideTries > 0：bypass 已激活（SIGSEGV handler 已成功处理过自毁）
    //   2. gDexHelperBiasCache != 0 && si_code <= 0：DexHelper 已加载，且信号来自进程外部
    //      (si_code <= 0 包含 SI_QUEUE/-1、SI_TKILL/-6、SI_USER/0，不包含 SI_KERNEL/128)
    //      这是为了覆盖 DexHelper 在第一次 SIGSEGV 被处理之前就发出 SIGABRT 的情况。
    //      （例如：stack_chk_fail → abort() → rt_tgsigqueueinfo 在任何 SIGSEGV 之前触发）
    {
        struct sigaction sa_abrt{};
        sa_abrt.sa_sigaction = [](int sig, siginfo_t* info, void* /*ctx*/) {
            if (sig != SIGABRT) return;
            int si_code = info ? info->si_code : 0;
            // 条件 1：bypass 已通过 SIGSEGV handler 激活
            bool bypass_active = (gMainSuicideTries > 0);
            // 条件 2：DexHelper 已加载，且信号来自外部（非内核自发）
            // si_code <= 0 覆盖 SI_QUEUE(-1)、SI_TKILL(-6)、SI_USER(0)
            // 排除 SI_KERNEL(128) 和其他内核内部信号
            bool dh_external = (gDexHelperBiasCache != 0 && si_code <= 0);
            if (bypass_active || dh_external) {
                LOGI("SecNeo SIGABRT blocked si_code=%d from pid=%d uid=%d "
                     "(bypass_active=%d dh_external=%d dh_base=0x%lx tries=%d)",
                     si_code,
                     info ? info->si_pid : -1,
                     info ? info->si_uid : -1,
                     (int)bypass_active, (int)dh_external,
                     (unsigned long)gDexHelperBiasCache,
                     gMainSuicideTries);
                return;  // 吞掉：DexHelper 自保杀手
            }
            // bypass 未激活时：恢复默认并重新发送
            struct sigaction dfl{};
            dfl.sa_handler = SIG_DFL;
            sigaction(SIGABRT, &dfl, nullptr);
            syscall(SYS_tgkill, syscall(SYS_getpid), syscall(SYS_gettid), SIGABRT);
        };
        sa_abrt.sa_flags = SA_SIGINFO | SA_ONSTACK;
        sigemptyset(&sa_abrt.sa_mask);
        sigaction(SIGABRT, &sa_abrt, &gOldSigabrt);
    }

    // ── Seccomp：在内核层拦截 DexHelper 对自身进程发 SIGKILL/SIGABRT 的 inline SVC ──
    // DexHelper 检测到 Xposed 后用 `svc #0` 直接调内核，完全绕过 GOT hook。
    // 覆盖：kill / tgkill / rt_sigqueueinfo / rt_tgsigqueueinfo
    // 目标信号：SIGKILL(9) / SIGABRT(6)，仅针对本进程 pid。
    // si_code=-1(SI_QUEUE) 说明 DexHelper 用 rt_tgsigqueueinfo(297) 而非 rt_sigqueueinfo(311)。
    // SECCOMP_FILTER_FLAG_TSYNC(1) 把过滤器同步到进程内所有线程。
    {
#ifndef SYS_kill
#define SYS_kill        62
#endif
#ifndef SYS_tgkill
#define SYS_tgkill      234
#endif
#ifndef SYS_rt_sigqueueinfo
#define SYS_rt_sigqueueinfo  311
#endif
#ifndef SYS_rt_tgsigqueueinfo
#define SYS_rt_tgsigqueueinfo 297
#endif
#ifndef SYS_seccomp
#define SYS_seccomp     277
#endif
        // seccomp_data 字段偏移（arm64，64-bit kernel）
        // struct seccomp_data { int nr(0); __u32 arch(4); __u64 ip(8); __u64 args[6](16+8*i); }
        static constexpr uint32_t OFF_NR     = 0;   // nr
        static constexpr uint32_t OFF_ARG0   = 16;  // args[0]
        static constexpr uint32_t OFF_ARG1   = 24;  // args[1]
        static constexpr uint32_t OFF_ARG2   = 32;  // args[2]

        pid_t my_pid = static_cast<pid_t>(::getpid());

        // BPF 程序：
        // SECCOMP_SECTION(nr, off_pid, off_sig) — 匹配 pid==my_pid 时 block SIGKILL/SIGABRT
        //   [0] LD nr
        //   [1] JEQ nr jt=0 jf=7   (match→[2], no→skip 7→next section)
        //   [2] LD arg_pid
        //   [3] JEQ my_pid jt=0 jf=3 (match→[4], no→[7]=ALLOW)
        //   [4] LD arg_sig
        //   [5] JEQ SIGKILL jt=2 jf=0 (match→[8]=BLOCK, no→[6])
        //   [6] JEQ SIGABRT jt=1 jf=0 (match→[8]=BLOCK, no→[7]=ALLOW)
        //   [7] RET ALLOW
        //   [8] RET EPERM
        //
        // SECCOMP_SECTION_KILL(nr, off_pid, off_sig) — 还额外拦截 pid==0 和 pid==-my_pid
        //   [0] LD nr
        //   [1] JEQ nr jt=0 jf=9   (match→[2], no→skip 9→next section)
        //   [2] LD arg_pid
        //   [3] JEQ my_pid jt=1 jf=0  (match→[5], no→[4])
        //   [4] JEQ 0      jt=0 jf=1  (match→[5], no→[6])
        //   [5] JEQ -my_pid jt=0 jf=3 (match→[9]=ALLOW? NO: we want block)
        //       Wait, need to check: if pid==0 or pid==my_pid or pid==-my_pid → check sig → block
        // Rewrite for 3-way OR on pid:
        //   [0] LD nr
        //   [1] JEQ nr jt=0 jf=10
        //   [2] LD arg_pid
        //   [3] JEQ my_pid jt=4 jf=0  (match→[8]=LD sig, no→[4])
        //   [4] JEQ 0 jt=3 jf=0       (match→[8]=LD sig, no→[5])
        //   [5] JEQ (uint32)(-my_pid) jt=2 jf=0  (match→[8], no→[6])
        //   [6] JEQ (uint32)(-pgid) jt=1 jf=0    (match→[8], no→[7]=ALLOW)
        //   [7] RET ALLOW
        //   [8] LD arg_sig
        //   [9] JEQ SIGKILL jt=1 jf=0 (match→[11]=BLOCK, no→[10])
        //   [10] JEQ SIGABRT jt=0 jf=1 (match→[11]=BLOCK, no→[12]=ALLOW)
        //   [11] RET EPERM
        //   [12] RET ALLOW
        // 13 instructions. Too complex. Use simpler approach:
        //
        // For kill: block if (pid==my_pid||pid==0) AND sig==SIGKILL/SIGABRT
        //   [0] LD nr
        //   [1] JEQ nr jt=0 jf=9
        //   [2] LD arg_pid
        //   [3] JEQ my_pid jt=1 jf=0  (→[5] match, →[4] no-match)
        //   [4] JEQ 0 jt=0 jf=4       (→[5] match, →[9]=ALLOW no-match)
        //   [5] LD arg_sig
        //   [6] JEQ SIGKILL jt=2 jf=0 (→[9]=BLOCK match, →[7] no-match)
        //   [7] JEQ SIGABRT jt=1 jf=0 (→[9]=BLOCK match, →[8]=ALLOW no-match)
        //   [8] RET ALLOW
        //   [9] RET EPERM
        // 10 instructions. jf at [1] = 8 (skip to [10]).
        //
        // 注：每段以 "LD nr" 开头保证各段独立，不依赖上一段遗留的 accumulator 值。

#define SECCOMP_SECTION(syscall_nr, off_pid, off_sig)               \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, OFF_NR),                    \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(syscall_nr), 0, 8), \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (off_pid)),                 \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(my_pid), 0, 4),\
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (off_sig)),                 \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SIGKILL,  3, 0),\
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SIGABRT,  2, 0),\
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SIGILL,   1, 0),\
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),                  \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (uint32_t)EPERM)

        // 扩展版：同时拦截 kill(0,SIGKILL) 和 kill(my_pid,SIGKILL)
        // 10 指令，next section 在 offset +10。
        //  [0]LD nr [1]JEQ→9 [2]LD pid [3]JEQ(my_pid)jt1jf0→[5]/[4]
        //  [4]JEQ(0)jt0jf4→[5]/[9=ALLOW] [5]LD sig
        //  [6]JEQ(SIGKILL)jt2jf0→[9=EPERM]/[7]
        //  [7]JEQ(SIGABRT)jt1jf0→[9=EPERM]/[8=ALLOW]
        //  [8]RET ALLOW [9]RET EPERM
#define SECCOMP_SECTION_KILL_ZERO(syscall_nr, off_pid, off_sig)         \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, OFF_NR),                        \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(syscall_nr), 0, 9),\
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (off_pid)),                     \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(my_pid), 1, 0),    \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0,               0, 5),       \
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (off_sig)),                     \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SIGKILL,  3, 0),   \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SIGABRT,  2, 0),   \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SIGILL,   1, 0),   \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),                      \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (uint32_t)EPERM)

        struct sock_filter bpf[] = {
            // kill(pid, sig) — 拦截 pid==my_pid 或 pid==0（杀进程组）
            SECCOMP_SECTION_KILL_ZERO(SYS_kill,          OFF_ARG0, OFF_ARG1),
            // tgkill(tgid, tid, sig)
            SECCOMP_SECTION(SYS_tgkill,              OFF_ARG0, OFF_ARG2),
            // rt_sigqueueinfo(pid, sig, siginfo)
            SECCOMP_SECTION(SYS_rt_sigqueueinfo,     OFF_ARG0, OFF_ARG1),
            // rt_tgsigqueueinfo(tgid, tid, sig, siginfo)
            SECCOMP_SECTION(SYS_rt_tgsigqueueinfo,   OFF_ARG0, OFF_ARG2),
            // exit_group: 终止整个进程组，DexHelper 可能用此绕过 kill/tgkill 过滤
            // 拦截后返回 EPERM（调用方看起来像系统不支持）
            // 注意：不拦截 SYS_exit（单线程退出），否则 pthread_exit() 也会卡死
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, OFF_NR),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SYS_exit_group, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (uint32_t)EPERM),
            // 其余全部放行
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
#undef SECCOMP_SECTION
#undef SECCOMP_SECTION_KILL_ZERO

        struct sock_fprog prog;
        prog.len    = (unsigned short)(sizeof(bpf) / sizeof(bpf[0]));
        prog.filter = bpf;

        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        // flag=1 = SECCOMP_FILTER_FLAG_TSYNC：同步到进程内所有线程
        int sc_ret = (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 1U, &prog);
        if (sc_ret != 0) {
            // TSYNC 失败时降级：只在当前线程安装（flag=0）
            sc_ret = (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0U, &prog);
        }
        if (sc_ret == 0) {
            LOGI("seccomp kill-filter installed (pid=%d): "
                 "blocking kill(self|0)/tgkill/rt_sigqueueinfo/rt_tgsigqueueinfo(self,SIGKILL|SIGABRT)",
                 (int)my_pid);
        } else {
            LOGW("seccomp install failed errno=%d", errno);
        }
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

// 扫描刚解密的 DexHelper 代码区，NOP 掉 STR XZR,[X27,#0x3F8]（置零看门狗状态）
// 注意：必须使用 orig_mprotect 而非 ::mprotect，防止递归触发 hooked_mprotect。
static void scan_and_nop_dexhelper_region(void *addr, size_t len, MprotectFn orig_mprotect) {
    static constexpr uint32_t kStrXzrX27_3f8 = 0xF901FF7F;  // STR XZR,[X27,#0x3F8]  Rn=27(11011) Rt=31(11111)
    static constexpr uint32_t kStrXzrX27_3f0 = 0xF901FB7F;  // STR XZR,[X27,#0x3F0]
    static constexpr uint32_t kStrXzrX28_3f8 = 0xF901FF9F;  // STR XZR,[X28,#0x3F8]  Rn=28(11100)
    static constexpr uint32_t kNop            = 0xD503201F;  // NOP

    // 性能修复：一次性批量读整页（单次 process_vm_readv），避免逐字节 syscall。
    // 旧版本逐 uint32_t 调用 safe_read_bytes → 每页 1024 次 syscall，造成 mprotect hook 整体
    // 执行时间 > 1秒，推高 DH 初始化耗时触发 ANR。
    static constexpr size_t kMaxBufWords = 0x1000 / 4;  // 最多扫描 4KB = 1 页
    uint32_t buf[kMaxBufWords];
    size_t read_words = (len / 4) < kMaxBufWords ? (len / 4) : kMaxBufWords;
    {
        struct iovec local_iov  = {buf, read_words * 4};
        struct iovec remote_iov = {addr, read_words * 4};
        ssize_t n = syscall(__NR_process_vm_readv, syscall(SYS_getpid),
                            &local_iov, 1, &remote_iov, 1, 0);
        if (n <= 0) return;
        read_words = static_cast<size_t>(n) / 4;
    }

    bool any_found = false;
    for (size_t i = 0; i < read_words; i++) {
        if (buf[i] == kStrXzrX27_3f8 || buf[i] == kStrXzrX27_3f0 || buf[i] == kStrXzrX28_3f8) {
            any_found = true;
            break;
        }
    }
    if (!any_found) return;

    // 有目标：先 mprotect 加 WRITE 权限
    if (orig_mprotect(addr, len, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGW("DexHelper mprotect: failed to make 0x%lx writable, errno=%d",
             reinterpret_cast<uintptr_t>(addr), errno);
        return;
    }

    // 重新直接扫描（已有写权限），使用 buf[] 中的索引定位目标地址后写 NOP。
    uint32_t *p = reinterpret_cast<uint32_t *>(addr);
    int found = 0;
    for (size_t i = 0; i < read_words; i++) {
        if (buf[i] == kStrXzrX27_3f8 || buf[i] == kStrXzrX27_3f0 || buf[i] == kStrXzrX28_3f8) {
            LOGI("DexHelper scan: NOP ins=0x%08x at 0x%lx", buf[i],
                 reinterpret_cast<uintptr_t>(&p[i]));
            p[i] = kNop;
            found++;
        }
    }
    __builtin___clear_cache(reinterpret_cast<char*>(addr),
                            reinterpret_cast<char*>(addr) + read_words * 4);
    orig_mprotect(addr, len, PROT_READ | PROT_EXEC);  // 恢复原权限
    LOGI("DexHelper scan: NOP'd %d STR-XZR gadgets in 0x%lx+0x%lx", found,
         reinterpret_cast<uintptr_t>(addr), len);
}

static int hooked_mprotect(void *addr, size_t len, int prot) {
    // 防止 patch_ret0_at 内部调用 mprotect 时递归进入
    if (gInMprotectHook) return gOrigMprotect(addr, len, prot);

    int ret = gOrigMprotect(addr, len, prot);

    // ── 处理 DexHelper 页面解密事件 ──────────────────────────────────────────
    // 触发条件：
    //   • gDexLoading=true（正在加载阶段）：做全量 patch
    //   • gDexLoading=false 但 bias 已知：probe 后 DexHelper 仍会逐步解密剩余
    //     代码页（如含 DH+0x491cc 的页），此时必须重新 patch，否则解密覆盖我们
    //     之前写入的 MOV X0,1;RET，导致主线程卡在原始函数体 → bgAnr。
    bool mh_is_loading = gDexLoading.load(std::memory_order_acquire);
    uintptr_t mh_bias  = gDexHelperBiasCache;
    // 仅在知道 bias 或正在加载时且目标含 PROT_EXEC 时才继续
    if (ret == 0 && (mh_is_loading || mh_bias != 0) && (prot & PROT_EXEC)) {

        uintptr_t bias = mh_bias;
        if (bias == 0) {
            bias = so_bias(kDexHelperSo);
            if (bias != 0) gDexHelperBiasCache = bias;
        }
        uintptr_t a = reinterpret_cast<uintptr_t>(addr);
        if (bias != 0 && a >= bias && a < bias + 0x200000UL) {
            uintptr_t ih_addr = bias + kIsHookedOffset;
            LOGI("mprotect hook: DexHelper exec addr=0x%lx len=0x%lx; probe@0x%lx loading=%d",
                 a, len, ih_addr, (int)mh_is_loading);
            if (proc_is_cgb()) {
                // ── 一次性：DexHelper 首次 mprotect 时就提升所有线程优先级 ──────
                // CGB DexHelper 在主线程同步解密 DEX（无 pthread worker）。
                // bgAnr=true 时 MIUI 把整个进程限制在小核，解密慢导致 bgAnr。
                // 在首次 mprotect 触发时（DexHelper 代码第一次可执行），对所有已有线程
                // 设置大核亲和性 + nice -20，确保解密阶段在最快的核上运行。
                static std::atomic<bool> sAffinitySet{false};
                if (!sAffinitySet.exchange(true)) {
                    // nice -20（最高 nice），需 CAP_SYS_NICE；失败则静默
                    ::setpriority(PRIO_PROCESS, 0, -20);
                    // 大核亲和性：同时对主线程（mprotect 在主线程调用）和所有其他线程设置
                    cpu_set_t bigcores;
                    CPU_ZERO(&bigcores);
                    for (int c = 4; c <= 7; c++) CPU_SET(c, &bigcores);
                    // 设置当前线程（主线程）
                    ::sched_setaffinity(0, sizeof(bigcores), &bigcores);
                    // 遍历 /proc/self/task/ 对所有线程设置
                    DIR *task_dir = opendir("/proc/self/task");
                    if (task_dir) {
                        struct dirent *entry;
                        while ((entry = readdir(task_dir)) != nullptr) {
                            if (entry->d_name[0] == '.') continue;
                            pid_t tid = (pid_t)atoi(entry->d_name);
                            if (tid > 0) ::sched_setaffinity(tid, sizeof(bigcores), &bigcores);
                        }
                        closedir(task_dir);
                    }
                    LOGI("mprotect hook: early all-thread big-core affinity + nice -20 set");
                }
                // ── 仅在加载阶段做的初始化类 patch ──────────────────────────
                // 广发银行（CGB）DexHelper：0x32780 是合法的 isHooked 函数入口。
                // 解密完成后 mprotect PROT_EXEC 触发此 hook，此时正是 patch 的最佳时机。
                // 注意：不能在此持 gPatchMu，否则 patch_ret0_at→mprotect_rwx→mprotect()
                // 会再次进入本函数，试图加同一把锁，导致同线程自死锁。
                // 用 gInMprotectHook = true 防止 patch_ret0_at 内的 mprotect 触发递归。
                if (mh_is_loading) {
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
                // ── 扫描并 NOP 掉 STR XZR,[X27,#0x3F8] 等看门狗状态清零指令 ──
                // SIGBUS 代码（zeroing stack slot + BR unaligned）可能在当前页或相邻页
                scan_and_nop_dexhelper_region(addr, len, gOrigMprotect);
                // 也扫描前后各一页（DexHelper 可能未对这些页单独 mprotect）
                {
                    uintptr_t a = reinterpret_cast<uintptr_t>(addr);
                    for (int _pg = -2; _pg <= 2; _pg++) {
                        if (_pg == 0) continue;
                        uintptr_t page_start = a + static_cast<uintptr_t>(_pg) * 0x1000;
                        // 只扫描在 DexHelper exec 段范围内的页面
                        if (page_start < bias || page_start >= bias + 0x200000UL) continue;
                        scan_and_nop_dexhelper_region(reinterpret_cast<void*>(page_start), 0x1000, gOrigMprotect);
                    }
                }
                // ── 在正常执行上下文中 patch DexHelper GOT ──────────────────────
                patch_dexhelper_got(bias);
                // ── CGB DexHelper v2 已知栈溢出自杀函数 pre-patch ──────────────
                // 这些函数故意分配超大栈帧（STP [SP,-N]!）触发栈溢出 SIGSEGV。
                // 主线程的可以靠 SIGSEGV handler 在运行时捕获，但后台看门狗线程
                // （如 ScoutStat 对应 0x4A2EC）自己的栈已耗尽，signal handler 无法
                // 在其栈上运行，必须在此提前 patch 为 MOV X0,0;RET。
                {
                    // 自杀函数：patch 成 MOV X0,0;RET（返回0=未检测到篡改）
                    static const uintptr_t kCGBSuicideFnOffsets[] = {
                        0xa6b90UL,  // DexHelper detection function (patch to MOV X0,0;RET to skip)
                        0x4A21CUL,  // main-thread Xposed check suicide #1
                        0x4A2ECUL,  // watchdog thread suicide (ScoutStat)
                        0x41648UL,  // main-thread Xposed check suicide #2
                        0x41044UL,  // main-thread Xposed check suicide #3
                        0x49D00UL,  // main-thread Xposed check suicide #4
                        0x491F8UL,  // main-thread Xposed check suicide #5
                        0x41710UL,  // possible variant
                        0x41060UL,  // possible variant
                    };
                    static const char *kCGBSuicideLabels[] = {
                        "detection.cgb.mprotect",    // DH+0xa6b90
                        "suicide.cgb.stackof.prepatch",
                        "suicide.cgb.stackof.prepatch",
                        "suicide.cgb.stackof.prepatch",
                        "suicide.cgb.stackof.prepatch",
                        "suicide.cgb.stackof.prepatch",
                        "suicide.cgb.stackof.prepatch",
                        "suicide.cgb.stackof.prepatch",
                        "suicide.cgb.stackof.prepatch",
                    };
                    for (size_t i = 0; i < sizeof(kCGBSuicideFnOffsets)/sizeof(kCGBSuicideFnOffsets[0]); i++) {
                        uintptr_t off = kCGBSuicideFnOffsets[i];
                        const char *label = kCGBSuicideLabels[i];
                        void *fn = reinterpret_cast<void*>(bias + off);
                        // 检查地址可访问且是合法函数入口（首指令不是 NOP/RET）
                        uint32_t first = 0;
                        if (safe_read_bytes(reinterpret_cast<uintptr_t>(fn), &first, sizeof(first))) {
                            if (first == 0xD65F03C0u || first == 0xD503201Fu) continue; // 已是RET/NOP
                            gInMprotectHook = true;
                            patch_ret0_at(fn, label);
                            gInMprotectHook = false;
                        }
                    }
                    // DH+0x491CC 是自杀探测函数（故意超大栈帧触发 SIGSEGV）：
                    // patch 成 MOV X0,0;RET（返回0=探测"通过"，调用方 while(probe!=0) 退出）。
                    // 不 patch 则原始代码立即 SIGSEGV（stack overflow suicide）→ 进程崩溃。
                    // Java 侧 DEX 加载延迟通过提升 dex_thread_wrapper 工作线程优先级解决。
                    static const uintptr_t kCGBProbeFnOffsets[] = {
                        0x491CCUL,  // stack-guard suicide probe: return 0 = probe "passed"
                    };
                    static const char *kCGBProbeLabels[] = {
                        "stackguard.probe.cgb.491cc.ret0",
                    };
                    for (size_t i = 0; i < sizeof(kCGBProbeFnOffsets)/sizeof(kCGBProbeFnOffsets[0]); i++) {
                        uintptr_t off = kCGBProbeFnOffsets[i];
                        const char *label = kCGBProbeLabels[i];
                        void *fn = reinterpret_cast<void*>(bias + off);
                        uint32_t first = 0;
                        if (safe_read_bytes(reinterpret_cast<uintptr_t>(fn), &first, sizeof(first))) {
                            if (first == 0xD65F03C0u || first == 0xD503201Fu) continue; // 已是RET/NOP
                            if (first == 0xD2800000u) continue; // 已是MOV W0,0
                            gInMprotectHook = true;
                            patch_ret0_at(fn, label);
                            gInMprotectHook = false;
                        }
                    }
                }
                } // end if (mh_is_loading)

                // ── 始终重新 patch 关键函数（无论 gDexLoading 是否已释放）──────
                // DexHelper 在 probe longjmp 之后才解密包含 DH+0x491cc 等的页，
                // 此时 gDexLoading == false，上面的初始化 patch 块不会运行。
                // 我们在每次任意 DexHelper 页变 EXEC 时都重试，确保 patch 存活。
                {
                    gInMprotectHook = true;
                    // isHooked：确保始终 ret0
                    {
                        void *fn = reinterpret_cast<void*>(ih_addr);
                        uint32_t first = 0;
                        if (safe_read_bytes(reinterpret_cast<uintptr_t>(fn), &first, 4)) {
                            if (first != 0xD65F03C0u && first != 0xD2800000u)
                                patch_ret0_at(fn, "isHooked.cgb.reapply");
                        }
                    }
                    // 探测函数 DH+0x491cc：确保始终 ret0
                    {
                        void *fn = reinterpret_cast<void*>(bias + 0x491CCUL);
                        uint32_t first = 0;
                        if (safe_read_bytes(reinterpret_cast<uintptr_t>(fn), &first, 4)) {
                            if (first != 0xD65F03C0u && first != 0xD2800000u)
                                patch_ret0_at(fn, "stackguard.probe.cgb.491cc.ret0.reapply");
                        }
                    }
                    // 自杀函数组：确保始终 ret0
                    {
                        static const uintptr_t kReapplyOffsets[] = {
                            0xa6b90UL, 0x4A21CUL, 0x4A2ECUL, 0x41648UL, 0x41044UL,
                            0x49D00UL, 0x491F8UL, 0x41710UL, 0x41060UL,
                        };
                        for (auto off : kReapplyOffsets) {
                            void *fn = reinterpret_cast<void*>(bias + off);
                            uint32_t first = 0;
                            if (safe_read_bytes(reinterpret_cast<uintptr_t>(fn), &first, 4)) {
                                if (first != 0xD65F03C0u && first != 0xD503201Fu && first != 0xD2800000u)
                                    patch_ret0_at(fn, "suicide.cgb.reapply");
                            }
                        }
                    }
                    gInMprotectHook = false;
                }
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
    gOrigMprotectFwd = gOrigMprotect;  // 同步给 try_skip_unaligned_branch 使用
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
    // 如果循环因 gDexLoading=false（probe 完成）退出但还没找到 bias，
    // 用 mprotect hook 已经写入的 gDexHelperBiasCache 兜底。
    // （probe 前 mprotect hook 已设置 gDexHelperBiasCache；release-acquire 确保可见性）
    if (bias == 0) {
        bias = gDexHelperBiasCache;
        if (bias != 0) {
            LOGI("race-patcher: using mprotect bias=0x%lx (loop exited early)", bias);
        }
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
            // ── 持续监控 DH+0x491cc（probe 函数）──────────────────────────────
            // DexHelper 在 siglongjmp 后才解密包含该函数的代码页；解密时会直接
            // 覆盖我们在 mprotect hook 里写入的 patch（因为那时页是 PROT_RWX，
            // DexHelper 不需要再调 mprotect，hook 感知不到）。
            // 解决方案：此线程循环轮询，一旦字节被还原就立即重 patch，确保
            // 主线程执行到 DH+0x491cc 时拿到的是 MOV W0,1;RET，而不是原始逻辑
            // （原始逻辑会长时间阻塞 → bgAnr=true → 14s 后 Android 终止进程）。
            {
                // 顺带持续守护 isHooked / suicide 和 DH+0x491cc 探测函数
                static const uintptr_t kGuardOffsets[] = {
                    0x32780UL,   // isHooked  → ret0
                    0xa6b90UL,   // detection → ret0
                    0x4A21CUL,   // suicide #1 → ret0
                    0x4A2ECUL,   // suicide #2 → ret0
                    0x41648UL,   // suicide #3 → ret0
                    0x41044UL,   // suicide #4 → ret0
                    0x49D00UL,   // suicide #5 → ret0
                    0x491F8UL,   // suicide #6 → ret0
                    0x491CCUL,   // stackguard probe → ret0
                };
                static const int kGuardCount =
                    (int)(sizeof(kGuardOffsets) / sizeof(kGuardOffsets[0]));

                // 监控最多 12 秒（12000 × 1ms）；bgAnr 超时 ~15s，留足余量
                for (int pw = 0; pw < 12000; pw++) {
                    // 检查 isHooked / suicide
                    for (int gi = 0; gi < kGuardCount; gi++) {
                        uintptr_t addr = bias + kGuardOffsets[gi];
                        uint32_t first = 0;
                        if (safe_read_bytes(addr, &first, 4)) {
                            uint32_t ret0 = 0xD2800000u;
                            uint32_t nop  = 0xD503201Fu;
                            uint32_t ret  = 0xD65F03C0u;
                            if (first != ret0 && first != nop && first != ret) {
                                gInMprotectHook = true;
                                patch_ret0_at(reinterpret_cast<void*>(addr), "guard.cgb.watcher");
                                gInMprotectHook = false;
                            }
                        }
                    }
                    struct timespec ts2 = {0, 1'000'000};  // 1ms
                    nanosleep(&ts2, nullptr);
                }
                LOGI("race-watcher: done (12s elapsed)");
            }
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
        // mprotect hook 也保留：DexHelper 的 JNI_OnLoad 阶段继续用 mprotect 解密代码页，
        // 我们需要在每次解密时扫描并 NOP STR XZR,[X27,#0x3F8]（零化上下文自杀代码）。
        // hook 将在 SIGBUS 处理完成后（try_skip_unaligned_branch 中）自动卸载。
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
    if (is_self_kill_target(pid) && (sig == SIGKILL || sig == SIGTERM || sig == SIGILL ||
        (sig == SIGABRT && gMainSuicideTries > 0))) {
        LOGI("blocked self kill(pid=%d, sig=%d)", (int)pid, sig);
        return 0;
    }
    return gOrigKill(pid, sig);
}

static int hooked_tgkill(int tgid, int tid, int sig) {
    if (tgid == static_cast<int>(getpid()) && (sig == SIGKILL || sig == SIGTERM || sig == SIGILL ||
        (sig == SIGABRT && gMainSuicideTries > 0))) {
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

// ─── sigqueue hook：挡住 DexHelper watchdog 通过 sigqueue() 发送的 SIGABRT ─────
using SigqueueFn = int (*)(pid_t, int, const union sigval);
static SigqueueFn gOrigSigqueue = nullptr;
static InlineHook gSigqueueHook;

static int hooked_sigqueue(pid_t pid, int sig, const union sigval value) {
    if (sig == SIGABRT && (pid == 0 || pid == getpid())) {
        LOGI("blocked sigqueue SIGABRT to self (pid=%d)", (int)pid);
        return 0;
    }
    if (gOrigSigqueue) return gOrigSigqueue(pid, sig, value);
    return 0;
}

// (inline fgets/fgets_chk hooks removed: patching libc bytes is detected by app's anti-tamper scan)

static bool install_kill_hooks() {
    bool ok1 = install_symbol_hook("kill", reinterpret_cast<void *>(&hooked_kill),
                                   &gKillHook, reinterpret_cast<void **>(&gOrigKill));
    bool ok2 = install_symbol_hook("tgkill", reinterpret_cast<void *>(&hooked_tgkill),
                                   &gTgkillHook, reinterpret_cast<void **>(&gOrigTgkill));
    // sigqueue 用于 DexHelper watchdog 通过 SI_QUEUE 发 SIGABRT
    install_symbol_hook("sigqueue", reinterpret_cast<void *>(&hooked_sigqueue),
                        &gSigqueueHook, reinterpret_cast<void **>(&gOrigSigqueue));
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
    // 先 unhook pthread_create，让 DexHelper 的反 hook 检测看到干净字节
    // 防止 watchdog 线程启动后扫到 trampoline（LDR X17/BR X17）触发自毁
    unhook_pthread_create();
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

    // ── Zygote 预热：提前解析 dlsym 地址，fork 后子进程直接使用缓存值 ───────
    // DexHelper GOT 扫描需要 fgets/fread/fopen/malloc/openat 等地址，
    // 每次 dlsym 约 5ms；在 Zygote 阶段预解析后通过 fork() 传递，
    // 完全消除目标进程启动期间的 dlsym 开销（节省 ~35ms ANR 预算）。
    if (!gOrigFgets)      gOrigFgets      = reinterpret_cast<FgetsFn>(::dlsym(RTLD_DEFAULT, "fgets"));
    if (!gOrigFread)      gOrigFread      = reinterpret_cast<FreadFn>(::dlsym(RTLD_DEFAULT, "fread"));
    if (!gPreCacheFopen)  gPreCacheFopen  = ::dlsym(RTLD_DEFAULT, "fopen");
    if (!gPreCacheMalloc) gPreCacheMalloc = ::dlsym(RTLD_DEFAULT, "malloc");
    if (!gPreCacheOpenat) gPreCacheOpenat = ::dlsym(RTLD_DEFAULT, "openat");
    if (!gPreCacheFgtsCk) gPreCacheFgtsCk = ::dlsym(RTLD_DEFAULT, "__fgets_chk");
    if (!gPreCacheFrdCk)  gPreCacheFrdCk  = ::dlsym(RTLD_DEFAULT, "__fread_chk");
}

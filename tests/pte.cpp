// SPDX-License-Identifier: GPL-2.0-only
// Uses only a forked child's private code. Requires the matching module loaded.
#include <dfm/driver.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
extern "C" const unsigned char dfm_pte_vector_begin[], dfm_pte_vector_point[], dfm_pte_vector_end[];
struct VectorImage { uint64_t q[32][2]; uint32_t fpcr, fpsr; };
static VectorImage vector_image(unsigned batch, uint64_t value) {
    VectorImage out{};
    for (unsigned n = 0; n < 32; ++n) {
        out.q[n][0] = 0x0123456789abcdefULL ^ (uint64_t(n) << 32) ^ value;
        out.q[n][1] = 0xfedcba9876543210ULL ^ (uint64_t(batch) << 32) ^ n;
    }
    out.fpcr = batch & 1 ? 0x00400000 : 0x00800000;
    // FPSR cumulative exception flags occupy bits 0..4; bit 5 is RES0.
    // The post-CLEAR sixth batch must not compare a reserved bit as writable.
    out.fpsr = 1U << (batch % 5);
    return out;
}
static dfm_pte_rule write_rule(uint64_t address, unsigned batch) {
    dfm_pte_rule r{};r.address=address;r.x_mask=1;r.x[0]=1024+batch;
    r.q_mask=1U | (1U<<31);r.flags=DFM_PTE_RULE_FPCR | DFM_PTE_RULE_FPSR;
    r.q[0][0]=0x1122334455667788ULL+batch;r.q[0][1]=0x8877665544332211ULL+batch;
    r.q[31][0]=0xabcdef0198765432ULL+batch;r.q[31][1]=0x1234567890abcdefULL+batch;
    r.fpcr=0x00400000;r.fpsr=0x08000001;
    return r;
}

static void require(bool ok, const char* what) {
    if (!ok) { std::fprintf(stderr, "FAIL: %s (errno=%d)\n", what, errno); throw std::runtime_error(what); }
}
static void wait_stopped(pid_t pid) {
    int status = 0;
    require(waitpid(pid, &status, WUNTRACED) == pid && WIFSTOPPED(status), "child stop");
}
static bool raw_invalid(dfm_pte_set_req& r) {
    errno = 0;
    return ioctl(dfm::native_handle(), DFM_IOCTL_PTE_SET, &r) == -1 && errno == EINVAL;
}
struct PteDirectRead { uint32_t word; };
static int run() {
    if (getuid() != 0) { std::puts("SKIP: root required for target ptrace policy"); return 77; }
    require(dfm::init(), "driver connection");
    dfm_pte_info_req info{};
    const auto result = dfm::pte_info(info);
    if (result == -ENOTTY || result == -EINVAL || (!result &&
        (info.flags & (DFM_PTE_INFO_AVAILABLE | DFM_PTE_INFO_FPSIMD |
                       DFM_PTE_INFO_WRITE_GPR | DFM_PTE_INFO_WRITE_FPSIMD)) !=
        (DFM_PTE_INFO_AVAILABLE | DFM_PTE_INFO_FPSIMD |
         DFM_PTE_INFO_WRITE_GPR | DFM_PTE_INFO_WRITE_FPSIMD))) {
        std::printf("SKIP: PTE backend unavailable (%ld/%d)\n", result, info.backend_errno);
        dfm::close(); return 77;
    }
    require(result == 0 && info.abi_version == DFM_PTE_ABI_VERSION, "PTE information");
    const auto page_size = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    void* code = mmap(nullptr, page_size, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(code != MAP_FAILED, "private fixture page");
    const auto code_bytes = size_t(dfm_pte_vector_end - dfm_pte_vector_begin);
    const auto point_offset = size_t(dfm_pte_vector_point - dfm_pte_vector_begin);
    require(code_bytes <= page_size && point_offset < code_bytes, "bounded vector fixture");
    std::memcpy(code, dfm_pte_vector_begin, code_bytes);
    __builtin___clear_cache(static_cast<char*>(code), static_cast<char*>(code) + code_bytes);
    require(mprotect(code, page_size, PROT_READ | PROT_EXEC) == 0, "RX fixture");
    auto* direct = static_cast<PteDirectRead*>(mmap(nullptr, sizeof(PteDirectRead),
        PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    require(direct != MAP_FAILED, "shared direct-read result");
    direct->word = 0;
    const pid_t child = fork(); require(child >= 0, "fork fixture");
    if (!child) {
        raise(SIGSTOP);
        auto fn = reinterpret_cast<uint64_t (*)(uint64_t, const VectorImage*, VectorImage*)>(code);
        for (unsigned batch = 0; batch < 6; ++batch) {
            for (uint64_t i = 0; i < 100; ++i) {
                if (batch == 5 && i == 0) {
                    const pid_t probe = fork();
                    if (probe < 0) _exit(5);
                    if (probe == 0) {
                        const auto inherited = *reinterpret_cast<volatile const uint32_t*>(
                            static_cast<const char*>(code) + point_offset);
                        _exit(inherited == 0x91000400U ? 0 : 6);
                    }
                    int child_status = 0;
                    if (waitpid(probe, &child_status, 0) != probe ||
                        !WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0)
                        _exit(7);
                }
                const auto in = vector_image(batch, i); VectorImage returned{};
                if (batch == 5) {
                    direct->word = *reinterpret_cast<volatile const uint32_t*>(
                        static_cast<const char*>(code) + point_offset);
                }
                auto expected=in;uint64_t expected_result=i+1;
                if (batch==2 || batch==3) {
                    const auto r=write_rule(0, batch);
                    expected_result=r.x[0]+1;
                    std::memcpy(expected.q[0],r.q[0],16);std::memcpy(expected.q[31],r.q[31],16);
                    expected.fpcr=r.fpcr;expected.fpsr=r.fpsr;
                }
                if (fn(i, &in, &returned) != expected_result || std::memcmp(&expected, &returned, sizeof(in))) _exit(3);
            }
            raise(SIGSTOP);
        }
        _exit(0);
    }
    struct Cleanup {
        pid_t pid; void* code; size_t size; void* direct;
        ~Cleanup() { dfm::pte_clear(); if (pid > 0) { kill(pid, SIGKILL); waitpid(pid, nullptr, 0); }
                     munmap(code, size); munmap(direct, sizeof(PteDirectRead)); dfm::close(); }
    } cleanup{child, code, page_size, direct};
    wait_stopped(child);
    const uint64_t address = reinterpret_cast<uint64_t>(code) + point_offset;
    dfm_pte_set_req bad{}; bad.abi_version = 0; bad.pid = child;
    bad.point_count = 1; bad.addresses[0] = address;
    require(raw_invalid(bad), "invalid ABI rejected by kernel");
    bad.abi_version = 1;
    require(raw_invalid(bad), "old GPR-only ABI rejected rather than misdecoded");
    bad.abi_version = DFM_PTE_ABI_VERSION; bad.flags = 0x80000000U;
    require(raw_invalid(bad), "reserved flags rejected by kernel");
    require(dfm::pte_set(child, &address, 1) == 0, "set PTE breakpoint");
    require(dfm::pte_set(child, &address, 1) == -EALREADY, "owned session not replaced");
    auto out = std::make_unique<dfm_pte_snapshot>();
    uint64_t session_generation=0;
    for (unsigned batch = 0; batch < 5; ++batch) {
        if (batch==2 || batch==3) {
            const auto rule=write_rule(address,batch);
            require(dfm::pte_rules(session_generation,&rule,1)==0,"install/replace persistent rules once per batch");
        } else if(batch==4) {
            require(dfm::pte_rules(session_generation,nullptr,0)==0,"remove persistent rules without clearing trace");
        }
        require(kill(child, SIGCONT) == 0, "resume child"); wait_stopped(child);
        require(dfm::pte_read(*out) == 0, "read snapshot");
        session_generation=out->generation;
        require(out->total_hits == 100ULL * (batch + 1), "persistent exact hits on isolated child");
        require(out->record_count == 64 && out->dropped == out->total_hits - 64,
                "bounded ring overflow");
        require(out->last_error == 0 && out->rearms >= out->total_hits && out->armed_pages == 1,
                "native step rearms page");
        const auto& last = out->records[out->record_count - 1];
        require(last.address == address && last.pc == address && last.x[0] == 99,
                "GPR snapshot before original instruction");
        const auto expected = vector_image(batch, 99);
        require(last.fp_status == 0 && !std::memcmp(last.q, expected.q, sizeof(last.q)) &&
                last.fpcr == expected.fpcr && last.fpsr == expected.fpsr,
                "Q0-Q31 including both halves, FPCR and FPSR match the pre-instruction state");
        require(last.patch_status==((batch==2||batch==3)?DFM_PTE_PATCH_APPLIED:0),
                "persistent rules applied only during their configured batches");
        require(std::memcmp(code, dfm_pte_vector_begin, code_bytes) == 0, "original instructions unchanged");
    }
    require(dfm::pte_clear() == 0 && dfm::pte_clear() == 0, "idempotent UXN clear");
    if (info.flags & DFM_PTE_INFO_BRK_SHADOW) {
        require(dfm::pte_set(child, &address, 1, DFM_PTE_SET_BRK_SHADOW) == 0,
                "set BRK shadow backend");
        uint32_t original_word = 0, observed_word = 0;
        std::memcpy(&original_word, static_cast<const char*>(code) + point_offset,
                    sizeof(original_word));
        require(original_word == 0x91000400U, "original ADD-immediate fixture");
        require(dfm::read_memory(child, address, &observed_word, sizeof(observed_word)) &&
                observed_word == original_word, "controlled read returns original instruction");
        require(kill(child, SIGCONT) == 0, "resume child with BRK shadow"); wait_stopped(child);
        require(dfm::pte_read(*out) == 0 && out->total_hits == 100 && out->last_error == 0,
                "BRK shadow emulates 100 ADD-immediate hits");
        require(direct->word == (0xd4200000U | (0xDFA1U << 5)),
                "target direct data read observes BRK word");
        require(dfm::read_memory(child, address, &observed_word, sizeof(observed_word)) &&
                observed_word == original_word, "controlled read returns original sidecar");
        require(dfm::pte_clear() == 0, "clear BRK shadow backend");
    } else {
        std::puts("DFM_PTE_DEVICE_BRK_SKIP: kernel user-break hook unavailable");
        require(kill(child, SIGCONT) == 0, "resume child after UXN clear"); wait_stopped(child);
        require(direct->word == 0x91000400U, "unpatched target direct read is original instruction");
        require(dfm::pte_read(*out) == -ENOENT, "clear removes UXN session");
    }
    require(kill(child, SIGCONT) == 0, "finish child");
    require(dfm::pte_read(*out) == -ENOENT, "clear removes session");
    int status = 0;
    require(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
            "native execution preserved after clear");
    cleanup.pid = -1;
    std::puts("DFM_PTE_DEVICE_PASS: UXN GPR/FPSIMD and persistent rules; BRK shadow ADD emulation, direct target-read and controlled original-read checks");
    return 0;
}
int main() { try { return run(); } catch (const std::exception&) { return 1; } }

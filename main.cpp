#define _FILE_OFFSET_BITS 64

#include <cerrno>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>

#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <thread>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#endif

static inline uint64_t nsec_now() {
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static inline double msec_since(uint64_t start_ns) {
    uint64_t now = nsec_now();
    return double(now - start_ns) / 1e6;
}

struct Args {
    std::string in_path;
    std::string out_path;
    uint64_t x0 = 1;
    uint64_t a  = 1103515245ull;
    uint64_t c  = 12345ull;
    uint64_t m  = (1ull << 31);
    size_t    max_file = 512ull * 1024 * 1024;
    bool show_help = false;
};

static void print_usage(const char* prog) {
    fprintf(stderr,
        "Usage:\n"
        "  %s -i /path/to/plain.txt -o /path/to/cipher.txt -x SEED -a A -c C -m MOD [-L MAX_BYTES]\n\n"
        "Options:\n"
        "  -i <path>   входной файл (открытый текст или шифротекст)\n"
        "  -o <path>   выходной файл (шифротекст или восстановленный текст)\n"
        "  -x <u64>    начальное значение ЛКГ (seed)\n"
        "  -a <u64>    множитель ЛКГ\n"
        "  -c <u64>    приращение ЛКГ\n"
        "  -m <u64>    модуль ЛКГ (m > 0)\n"
        "  -L <bytes>  макс. размер входного файла (по умолчанию 512 MiB)\n"
        "  -h          показать помощь\n\n"
        "Пример:\n"
        "  %s -i ./text.txt -o ./cipher.bin -x 4212 -a 84589 -c 45989 -m 217728\n",
        prog, prog
    );
}

static unsigned detect_cpu_cores() {
#ifdef _WIN32
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors ? (unsigned)si.dwNumberOfProcessors : 1u;
#else
#ifdef _SC_NPROCESSORS_ONLN
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n > 0) return (unsigned)n;
#endif
    return std::max(1u, std::thread::hardware_concurrency());
#endif
}

struct LcgParams {
    uint64_t x0, a, c, m;
    uint8_t* out;
    size_t   nbytes;
    int      err;
};

static void* lcg_thread_func(void* arg) {
    LcgParams* p = (LcgParams*)arg;
    if (!p || !p->out) {
        if (p) p->err = EINVAL;
        return nullptr;
    }
    if (p->m == 0) {
        p->err = EINVAL;
        return nullptr;
    }
    uint64_t X = p->x0 % p->m;
    for (size_t i = 0; i < p->nbytes; ++i) {
        X = ( (__uint128_t)p->a * X + p->c ) % p->m;
        p->out[i] = (uint8_t)(X & 0xFFu);
    }
    p->err = 0;
    return nullptr;
}

struct WorkerCtx {
    pthread_barrier_t* barrier;
    const uint8_t* text;
    const uint8_t* pad;
    uint8_t* out;
    size_t offset;
    size_t length;
    int err;
};

static void* worker_func(void* arg) {
    WorkerCtx* ctx = (WorkerCtx*)arg;
    if (!ctx || !ctx->barrier || !ctx->text || !ctx->pad || !ctx->out) {
        if (ctx) ctx->err = EINVAL;
        return nullptr;
    }
    const uint8_t* t = ctx->text + ctx->offset;
    const uint8_t* k = ctx->pad  + ctx->offset;
    uint8_t*       o = ctx->out  + ctx->offset;
    for (size_t i = 0; i < ctx->length; ++i) {
        o[i] = t[i] ^ k[i];
    }
    int rc = pthread_barrier_wait(ctx->barrier);
    (void)rc;
    ctx->err = 0;
    return nullptr;
}

struct MappedFile {
    int fd = -1;
    uint8_t* data = nullptr;
    size_t size = 0;
    bool mmapped = false;

    void close_all() {
        if (mmapped && data && size > 0) {
            munmap(data, size);
        }
        data = nullptr; size = 0; mmapped = false;
        if (fd >= 0) ::close(fd);
        fd = -1;
    }
};

static int map_input_file(const std::string& path, size_t max_size, MappedFile& mf, std::vector<uint8_t>& fallback) {
    mf.fd = ::open(path.c_str(), O_RDONLY);
    if (mf.fd < 0) return errno;

    struct stat st{};
    if (fstat(mf.fd, &st) != 0) {
        int e = errno; ::close(mf.fd); mf.fd = -1; return e;
    }
    if (!S_ISREG(st.st_mode)) {
        ::close(mf.fd); mf.fd = -1; return EINVAL;
    }
    if (st.st_size < 0) {
        ::close(mf.fd); mf.fd = -1; return EINVAL;
    }
    mf.size = (size_t)st.st_size;
    if (mf.size == 0) {
        mf.data = nullptr;
        mf.mmapped = false;
        return 0;
    }
    if (max_size > 0 && mf.size > max_size) {
        ::close(mf.fd); mf.fd = -1; return EFBIG;
    }
    void* addr = mmap(nullptr, mf.size, PROT_READ, MAP_PRIVATE, mf.fd, 0);
    if (addr != MAP_FAILED) {
        mf.data = (uint8_t*)addr;
        mf.mmapped = true;
        return 0;
    }
    fallback.resize(mf.size);
    size_t off = 0;
    while (off < mf.size) {
        ssize_t r = ::read(mf.fd, fallback.data() + off, mf.size - off);
        if (r < 0) {
            int e = errno; ::close(mf.fd); mf.fd = -1; return e;
        }
        if (r == 0) break;
        off += (size_t)r;
    }
    if (off != mf.size) {
        ::close(mf.fd); mf.fd = -1; return EIO;
    }
    mf.data = fallback.data();
    mf.mmapped = false;
    return 0;
}

static int write_all(int fd, const uint8_t* buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = ::write(fd, buf + off, n - off);
        if (w < 0) return errno;
        if (w == 0) return EIO;
        off += (size_t)w;
    }
    return 0;
}

int main(int argc, char** argv) {
    Args args;

    int opt;
    while ((opt = getopt(argc, argv, "i:o:x:a:c:m:L:h")) != -1) {
        switch (opt) {
            case 'i': args.in_path  = optarg; break;
            case 'o': args.out_path = optarg; break;
            case 'x': args.x0 = strtoull(optarg, nullptr, 10); break;
            case 'a': args.a  = strtoull(optarg, nullptr, 10); break;
            case 'c': args.c  = strtoull(optarg, nullptr, 10); break;
            case 'm': args.m  = strtoull(optarg, nullptr, 10); break;
            case 'L': args.max_file = (size_t)strtoull(optarg, nullptr, 10); break;
            case 'h': args.show_help = true; break;
            default: args.show_help = true; break;
        }
    }
    if (args.show_help || args.in_path.empty() || args.out_path.empty() || args.m == 0) {
        print_usage(argv[0]);
        return args.show_help ? 0 : 1;
    }

    uint64_t t0 = nsec_now();

    MappedFile mf{};
    std::vector<uint8_t> fallback_in;
    int rc = map_input_file(args.in_path, args.max_file, mf, fallback_in);
    if (rc != 0) {
        fprintf(stderr, "Error: cannot open/map input file '%s': %s\n", args.in_path.c_str(), strerror(rc));
        return 2;
    }

    const uint8_t* in_data = mf.data;
    size_t nbytes = mf.size;

    double dt_read = msec_since(t0);
    fprintf(stderr, "[timing] map/read input: %.3f ms (size=%zu bytes)\n", dt_read, nbytes);

    if (nbytes == 0) {
        int ofd = ::open(args.out_path.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0644);
        if (ofd < 0) {
            fprintf(stderr, "Error: cannot open output file '%s': %s\n", args.out_path.c_str(), strerror(errno));
            mf.close_all();
            return 3;
        }
        ::close(ofd);
        mf.close_all();
        fprintf(stderr, "Done: empty input -> empty output.\n");
        return 0;
    }

    t0 = nsec_now();
    std::vector<uint8_t> pad(nbytes);
    LcgParams lp{args.x0, args.a, args.c, args.m, pad.data(), nbytes, 0};
    pthread_t lcg_thread{};
    rc = pthread_create(&lcg_thread, nullptr, &lcg_thread_func, &lp);
    if (rc != 0) {
        fprintf(stderr, "Error: pthread_create for LCG: %s\n", strerror(rc));
        mf.close_all();
        return 4;
    }
    rc = pthread_join(lcg_thread, nullptr);
    if (rc != 0 || lp.err != 0) {
        fprintf(stderr, "Error: LCG thread failed: %s\n", (rc!=0)?strerror(rc):strerror(lp.err));
        mf.close_all();
        return 5;
    }
    double dt_lcg = msec_since(t0);
    fprintf(stderr, "[timing] LCG generation: %.3f ms\n", dt_lcg);

    t0 = nsec_now();
    unsigned N = detect_cpu_cores();
    if (N == 0) N = 1;

    pthread_barrier_t barrier;
    rc = pthread_barrier_init(&barrier, nullptr, N + 1);
    if (rc != 0) {
        fprintf(stderr, "Error: pthread_barrier_init: %s\n", strerror(rc));
        mf.close_all();
        return 6;
    }

    std::vector<uint8_t> out(nbytes);
    std::vector<WorkerCtx> wctx(N);
    std::vector<pthread_t> wthr(N);

    size_t base = nbytes / N;
    size_t rem  = nbytes % N;

    uint64_t t_workers_start = nsec_now();

    for (unsigned i = 0; i < N; ++i) {
        size_t chunk = base + (i < rem ? 1 : 0);
        size_t offset = (i < rem) ? i * (base + 1) : (rem * (base + 1) + (i - rem) * base);

        wctx[i].barrier = &barrier;
        wctx[i].text    = in_data;
        wctx[i].pad     = pad.data();
        wctx[i].out     = out.data();
        wctx[i].offset  = offset;
        wctx[i].length  = chunk;
        wctx[i].err     = 0;

        rc = pthread_create(&wthr[i], nullptr, &worker_func, &wctx[i]);
        if (rc != 0) {
            fprintf(stderr, "Error: pthread_create worker %u: %s\n", i, strerror(rc));
            for (unsigned j = 0; j < i; ++j) pthread_join(wthr[j], nullptr);
            pthread_barrier_destroy(&barrier);
            mf.close_all();
            return 7;
        }
    }

    int bret = pthread_barrier_wait(&barrier);
    (void)bret;
    double dt_xor_total = msec_since(t_workers_start);
    fprintf(stderr, "[timing] XOR workers total (spawn+work+barrier): %.3f ms, N=%u\n", dt_xor_total, N);

    for (unsigned i = 0; i < N; ++i) {
        pthread_join(wthr[i], nullptr);
        if (wctx[i].err != 0) {
            fprintf(stderr, "Error: worker %u failed: %s\n", i, strerror(wctx[i].err));
            pthread_barrier_destroy(&barrier);
            mf.close_all();
            return 8;
        }
    }

    pthread_barrier_destroy(&barrier);
    double dt_workers = msec_since(t0);
    fprintf(stderr, "[timing] workers phase (init+join): %.3f ms\n", dt_workers);

    t0 = nsec_now();
    int ofd = ::open(args.out_path.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (ofd < 0) {
        fprintf(stderr, "Error: cannot open output file '%s': %s\n", args.out_path.c_str(), strerror(errno));
        mf.close_all();
        return 9;
    }
    rc = write_all(ofd, out.data(), out.size());
    int close_rc = ::close(ofd);
    if (rc != 0 || close_rc != 0) {
        fprintf(stderr, "Error: writing output failed: %s\n", (rc!=0)?strerror(rc):strerror(errno));
        mf.close_all();
        return 10;
    }
    double dt_write = msec_since(t0);
    fprintf(stderr, "[timing] write output: %.3f ms\n", dt_write);

    mf.close_all();
    fprintf(stderr, "OK. Encrypted/Decrypted %zu bytes.\n", nbytes);

    return 0;
}

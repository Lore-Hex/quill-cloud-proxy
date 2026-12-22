// One request per process. No listener, credentials, mutable files or shared KV.
// The parent supplies a bounded ChatML prompt on stdin and validates the framed
// stdout before emitting final usage. All integers use network byte order.
#include "llama.h"
#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <grp.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>
#include <vector>

static void send_word(uint32_t value) {
    value = htonl(value);
    if (fwrite(&value, sizeof(value), 1, stdout) != 1) std::exit(1);
}

int main() {
    // Do not share the gateway UID or the privacy proxy's UID. Drop groups
    // before reading any request bytes, and refuse a partial transition.
    if (geteuid() == 0 && (setgroups(0, nullptr) || setgid(65531) || setuid(65531))) return 1;
    if (geteuid() != 65531 || getegid() != 65531) return 1;
    rlimit no_core{0, 0};
    if (setrlimit(RLIMIT_CORE, &no_core) || prctl(PR_SET_DUMPABLE, 0) ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || setpriority(PRIO_PROCESS, 0, 15)) return 1;
    cpu_set_t cpus, actual;
    CPU_ZERO(&cpus);
    CPU_SET(1, &cpus);
    CPU_SET(3, &cpus);
    if (sched_setaffinity(0, sizeof(cpus), &cpus) ||
        sched_getaffinity(0, sizeof(actual), &actual) || !CPU_EQUAL(&cpus, &actual)) return 1;

    uint32_t header[2];
    if (fread(header, sizeof(header), 1, stdin) != 1) return 1;
    const uint32_t len = ntohl(header[0]), limit = ntohl(header[1]);
    if (!len || len > 32768 || !limit || limit > 1024) return 1;
    std::vector<char> prompt(len);
    if (fread(prompt.data(), 1, len, stdin) != len || fgetc(stdin) != EOF) return 1;

    llama_log_set([](ggml_log_level, const char *, void *) {}, nullptr);
    llama_backend_init();
    auto params = llama_model_default_params();
    params.n_gpu_layers = 0;
    auto *model = llama_model_load_from_file("/peanut.gguf", params);
    if (!model) return 1;
    const auto *vocab = llama_model_get_vocab(model);
    std::vector<llama_token> tokens(2048);
    const int n = llama_tokenize(vocab, prompt.data(), len, tokens.data(), tokens.size(), true, true);
    if (n <= 0 || n + limit > tokens.size()) {
        send_word(0); // caller exceeded the context
        return 0;
    }
    auto cfg = llama_context_default_params();
    cfg.n_ctx = cfg.n_batch = 2048;
    cfg.n_threads = cfg.n_threads_batch = 1;
    auto *ctx = llama_init_from_model(model, cfg);
    if (!ctx) return 1;
    auto *sampler = llama_sampler_chain_init(llama_sampler_chain_default_params());
    llama_sampler_chain_add(sampler, llama_sampler_init_penalties(llama_vocab_n_tokens(vocab), 64, 1.3f, 0, 0));
    llama_sampler_chain_add(sampler, llama_sampler_init_top_k(40));
    llama_sampler_chain_add(sampler, llama_sampler_init_top_p(0.9f, 1));
    llama_sampler_chain_add(sampler, llama_sampler_init_temp(0.6f));
    llama_sampler_chain_add(sampler, llama_sampler_init_dist(LLAMA_DEFAULT_SEED));

    auto batch = llama_batch_get_one(tokens.data(), n);
    send_word(n);
    for (uint32_t i = 0; i < limit; ++i) {
        if (llama_decode(ctx, batch) != 0) return 1;
        tokens[0] = llama_sampler_sample(sampler, ctx, -1);
        if (llama_vocab_is_eog(vocab, tokens[0])) {
            send_word(0); // sampled EOS
            return 0;
        }
        char piece[1024];
        const int size = llama_token_to_piece(vocab, tokens[0], piece, sizeof(piece), 0, false);
        if (size <= 0 || size > int(sizeof(piece))) return 1;
        send_word(size);
        if (fwrite(piece, 1, size, stdout) != size || fflush(stdout)) return 1;
        batch = llama_batch_get_one(tokens.data(), 1);
    }
    send_word(UINT32_MAX); // length stop
    return 0;
}

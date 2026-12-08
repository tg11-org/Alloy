# Hugging Face proxy

Alloy can stand in front of the Hugging Face Hub, so every Hub client (`hf`, `huggingface_hub`, `transformers`,
`diffusers`, vLLM, llama.cpp's `-hf`...) reaches the Hub through `https://alloy.tg11.org/hf/<repo>`.

## Set up (server, once)

    alloy repo create huggingface --type proxy --format hf
    # optional: --upstream https://hf-mirror.example --max-file-mb 256

No restart is needed. The repository shows up on the home page and at `/hf/huggingface/`.

## Use it

    export HF_ENDPOINT=https://alloy.tg11.org/hf/huggingface      # PowerShell: $env:HF_ENDPOINT = "..."
    hf download Qwen/Qwen3-0.6B --local-dir ./Qwen3-0.6B
    hf download unsloth/gpt-oss-20b-GGUF --include "*Q4_K_M*" --local-dir ./gpt-oss-20b

## What the server keeps

The tg11 server has far less disk than a shelf of models needs, so the proxy splits the work:

| Request | What Alloy does |
|---|---|
| Repo info, file trees (`/api/models/...`, `/api/datasets/...`) | Cached for `metadata_ttl` (300 s), for good when the URL names a commit hash; served stale if the Hub is down |
| Files up to `max_file_bytes` (512 MiB): configs, tokenizers, small models | Fetched once, cached, served from Alloy (`X-Alloy-Cache: hit`) |
| Larger files (weights) | **Not stored.** Alloy answers with the Hub's own redirect to its CDN plus the `X-Repo-Commit`, `X-Linked-Etag` (SHA-256) and `X-Linked-Size` headers, so the client downloads from the CDN and checks the hash itself |
| Xet-stored files | The Xet headers pass through and the token refresh goes through Alloy; the chunks come from the Hub's Xet servers |
| Anything sent with a Hub token (`Authorization`) | Passed through, never cached, so a gated model's files are never served to someone without access |

Cached files count toward the same `[proxy] max_cache_bytes` and `unused_days` limits as the apt proxies
(`alloy cache stats`, `alloy cache prune`). The cache lives in `/var/lib/alloy/cache/hf/<repo>/`, one file per
request, named by hash.

Only the Hub paths a download needs are fetched: `api/models|datasets/<repo>[/revision|tree/...]`,
`.../xet-read-token/...` and `[datasets/]<repo>/resolve/<rev>/<file>`. Uploads, Spaces, discussions and
`whoami` are refused with 404; Alloy is not an open proxy.

## Config

    [huggingface]
    max_file_bytes = 536870912   # 512 MiB; per repository: `--max-file-mb` at create time

Raising it makes the server keep bigger files (and stream them through Cloudflare and the Linode's bandwidth).
Weights are best left as redirects: a whole model goes straight from the Hub's CDN to the machine that wants it.

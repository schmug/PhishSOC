# What the sender wants: check

Run this before changing `INTENT_CRITERIA`, `INTENT_INSTRUCTIONS`, the model or the threshold in `workers/security/intent.ts`. It sends made-up mail through the production `classifyIntent` and the real model.

```bash
npx esbuild scripts/intent-eval/run.ts --bundle --platform=node --format=esm --outfile=/tmp/intent-eval.mjs
CF_ACCOUNT_ID=... CF_API_TOKEN=$(npx wrangler auth token | tail -1) node /tmp/intent-eval.mjs
```

The number that matters is **people missed**: someone who wanted an answer but was sorted as a pitch or a notice. It must be 0. Any other miss only shows the wrong label.

This repo is public, so `cases.jsonl` holds made-up mail only. Point `CASES` at a file outside the repo to check your own mail, and share totals only.

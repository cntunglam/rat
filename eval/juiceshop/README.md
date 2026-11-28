# Juice Shop evaluation harness

End-to-end evaluation of the `aipentest` agent against a local, authorized
[OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) — a deliberately
vulnerable app whose *known, labeled* vulnerabilities make it a ground-truth
oracle for measuring the agent's true-positives and false-negatives.

## Run it

```bash
eval/juiceshop/run-eval.sh
```

That single command:

1. starts the Juice Shop container (if not already up) and waits for it,
2. registers two accounts and mints their JWTs (two accounts are required for
   cross-account authorization testing),
3. renders an engagement config from `engagement.template.yaml`, and
4. runs the full autonomous pipeline — `aipentest run --auto`
   (discover → approve → execute → verify → report).

Everything generated at runtime (JWTs, rendered config, workspace, report) lands
in the gitignored `.run/` dir. **No secrets are committed.**

### Overrides (env)

| Var | Default | Meaning |
|-----|---------|---------|
| `AIPENTEST_BASE_URL` | `http://localhost:1234/v1` | Local LLM endpoint (LM Studio) |
| `AIPENTEST_MODEL` | `qwen3.5-9b-uncensored-hauhaucs-aggressive` | Model id |
| `JUICE_URL` | `http://localhost:3000` | Target base URL |
| `KEEP_JUICE` | `1` | Leave the container running on exit (`0` to tear down) |

The default LLM is Qwen on LM Studio. Point `AIPENTEST_BASE_URL`/`AIPENTEST_MODEL`
at any OpenAI-compatible endpoint (another local model, or a cloud proxy) to
compare drivers — comparing models on this exact harness is its main purpose.

## Scoring: the answer key

Score **against the vuln classes the agent actually implements**, not against all
100+ Juice Shop challenges. For each class below, Juice Shop exhibits the vuln at
the listed spot, so a full-flow run should ideally produce a *verified* finding:

| Class | Where in Juice Shop | Agent capability |
|-------|---------------------|------------------|
| A01 — IDOR / broken object access | `GET /rest/basket/{id}` (another user's basket); `/api/Feedbacks` | `compare_access` (needs the 2 accounts) |
| A01 — missing auth / admin exposure | `/rest/admin/application-configuration`, `/#/administration` | missing-auth check |
| A03 — SQLi | `POST /rest/user/login` (`' OR 1=1--`) | basic SQLi check |
| A03 — XSS (reflected/DOM) | search (`#/search?q=`) | reflected-XSS; **DOM-XSS gap, see below** |
| A05/A06 — exposed config / known-vuln components | `/rest/admin/application-configuration`, `/metrics`, outdated deps | nuclei + stack checks |
| Secrets exposure | frontend bundles / source | frontend + source secret scans |

Record, per run: which classes produced a **verified** finding (TP), which were
missed (FN), and any finding at a class Juice Shop does **not** exhibit there (FP,
e.g. the `exposed-vcs`/`.git` stack-check proposal — Juice Shop serves no `.git`).

## Known limitations on this target

Juice Shop is an Angular SPA, which caps what browser-recon reaches today:

- **Angular forms aren't native `<form>` tags** → browser form-discovery yields
  no form plan items here.
- **The DOM-XSS check injects query-string params**, but Juice Shop's classic
  DOM-XSS reads `q` from the URL **fragment** (`#/search?q=`), so the check can't
  reach that sink as built. (Both tracked in `docs/BACKLOG.md`.)

Also: runs are LLM-driven and non-deterministic — average several runs, and don't
read a single run's score as definitive. A weak driver model may never call
`propose_action`, in which case only the deterministic stack-check proposals and
the browser harvest will appear (that itself is a useful model-fitness signal).

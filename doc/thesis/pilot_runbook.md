# Pilot Runbook — Multi-Step Chain Simulation

> Week 4 of the thesis implementation plan. The purpose of the pilot
> is to debug the engine end-to-end on ~20 participants, not to produce
> statistically meaningful numbers — those come from the Week 5 main
> study. Everything on this page is reproducible; nothing should
> require ad-hoc edits to the application.

---

## 0. Before the pilot — checklist

Tick these off before you invite anyone.

- [ ] KKU Human Research Ethics Committee clearance filed and approved.
- [ ] Welcome email announcing "the course includes occasional
  simulated-phishing exercises" sent to the pilot cohort at least
  one week before the first send. Keep the send receipt for the IRB file.
- [ ] `run-config.json` on the dev host has a valid `ai` block, a
  Sending Profile pointing at MailHog (not SES), and `contact_address`
  set to your KKU email.
- [ ] `chains/examples/credential-otp.json` loads clean —
  `go test ./models/ -run TestParseChainJSON_credentialOTPExample` passes.
- [ ] Database backup taken (`sqlite3 gophish.db ".backup pre-pilot.db"`).
- [ ] You have **two** admin accounts — one for running the campaign,
  one locked away for recovery if the first is compromised.

## 1. One-day reality check (before any user is involved)

Run the full chain against **yourself** using a disposable address.
This catches rendering and routing bugs the automated tests cannot see.

```bash
# 1. Build + start app with the stability/go-upgrade branch merged in
docker run -d --name gishflow --network gishflow-net \
  -p 3333:3333 -p 8080:80 \
  -v "$(pwd)":/app -v gishflow-data:/data -v gishflow-gocache:/go \
  -v "$(pwd)/run-config.json":/run/run-config.json \
  -w /app golang:1.21 \
  sh -c "go build -o /tmp/gophish . && exec /tmp/gophish --config /run/run-config.json"

# 2. In the admin UI, create:
#    - Group:    "pilot-self" with your test address
#    - Template: email with a link to /chain/{{.URL}}/login
#                (or any URL inside your phish server's domain)
#    - Campaign: ChainId = "credential-otp"
```

Walk through the chain in your browser. At each step, confirm:

| Step            | Expected                                                |
|-----------------|---------------------------------------------------------|
| Email arrives at MailHog | subject renders, link uses `/chain/{rid}/login` |
| GET `/chain/{rid}/login` | login form renders, no server error             |
| POST login               | redirect to `/chain/{rid}/otp`                  |
| GET  `/chain/{rid}/otp`  | OTP form renders                                |
| POST otp                 | redirect to `/chain/{rid}/training`             |
| Training page            | correct variant shown for the step you reached  |
| `/api/campaigns/{id}/chain_funnel` | returns `{"total":1,"counts":{"otp_submitted":1}, ...}` |

If **any** of those fail, do not proceed to step 2. Fix the bug first.

## 2. Inviting the pilot cohort

1. Export the pilot group as CSV (admin UI → Groups → Export).
2. Randomly assign half to control (legacy funnel) and half to treatment
   (chain) with:

   ```bash
   python scripts/assign_arms.py pilot.csv --seed 42 \
     --out-a pilot_control.csv --out-b pilot_treatment.csv
   ```

   The `--seed` is deliberately fixed so the assignment is
   reproducible for your thesis write-up.
3. Create **two** campaigns in the admin UI:
   - `pilot-control` using the standard landing page, ChainId empty.
   - `pilot-treatment` using the `credential-otp` chain.
4. Use the same Template (email subject + body) for both so the only
   independent variable is the landing-page path. Keep the two
   campaigns active for 48 hours.

## 3. Watching the pilot while it runs

Run this in a separate terminal every few minutes:

```bash
python scripts/export_chain_funnel.py gophish.db \
  --campaign pilot-treatment --out pilot_funnel.csv
cat pilot_funnel.csv
```

Numbers that should raise an eyebrow during a pilot:

- A step with zero victims **after** a step with many. Usually a
  template bug (wrong form field name) or a routing bug (OTP page
  POSTing to login). Open the browser dev tools against the live
  chain to see where the form goes.
- A spike at `otp_submitted` with the same hashed code for every
  victim. Means `hash_on_capture` is wired to a constant seed — check
  `hashCapture` in `models/chain_state.go`.
- Any status code besides 200/303/304/404 in the access log. Grep
  `docker logs gishflow` for 5xx and open an issue.

## 4. After the pilot

1. Snapshot the DB: `sqlite3 gophish.db ".backup post-pilot.db"`.
2. Export both campaigns:
   ```bash
   python scripts/export_chain_funnel.py gophish.db --out pilot_all.csv
   ```
3. Run the first-pass analysis:
   ```bash
   python scripts/analyze_chain.py pilot_all.csv
   ```
   This prints the step-level drop-off, Welch's t-test on quiz score,
   and a chi-square between arms. The numbers will be noisy at
   n=20 — the goal is "does the pipeline produce anything sensible",
   not "do I have a result yet".
4. Run a 15-minute debrief call with 3–5 pilot participants, chosen
   to span the funnel (one who clicked only, one who gave a password,
   one who gave an OTP). Write down UX friction they mention; those
   are your Week 5 fixes.
5. Close both campaigns in the admin UI (the "Complete" action), so
   no stray clicks land in the dataset after the window closes.

## 5. When to stop and not start the main study

Fail-closed criteria — if any are true, delay the main study:

- Any plaintext password or OTP found in `chain_states.steps_reached`
  JSON when you inspect the DB. The ethics invariant has failed.
- Any participant reported receiving the email from anyone other than
  the configured sending profile — rule out a mis-route.
- More than 20% of participants reported the exercise to IT before
  the training page was shown. The pretext or timing is wrong and
  your main-study sample is being burned by word-of-mouth before
  you even start.

Otherwise, proceed to the Week 5 main-study plan in
`doc/thesis/multistep-chain-design.md` section 8.

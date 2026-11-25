# Market notes: competitors, adjacent players, launch plan

Research done in chat between 2026-11-18 and 2026-11-24. Prices and details change: check them again before
using them in anything public.

## Direct competitors (same buyer: founders of AI-built apps)

| Who | What | Price seen |
|---|---|---|
| Vibe App Scanner | Automated scanner for vibe-coded apps | $29–49/month |
| VibeSafe | Automated scanner | $49, or $39/month |
| Aikido | "AI pentest" for Lovable apps | about $100 per test |
| Lovable (built in) | Security scan inside the Lovable builder | included |

## Nearby (different buyer or depth)

| Who | What | Why it's not us |
|---|---|---|
| AI pentest firms | AI-assisted penetration tests | $3k–8k, aimed at funded companies |
| Corgea, ZeroPath | AI code scanning (SAST) with suggested fixes | Developer tools for engineering teams |
| Delve, Comp AI | Compliance automation (SOC 2 etc.) | Compliance paperwork, not finding app bugs |
| Conveyor | Security questionnaire answering | About $9,600/year, sales teams |

## Asked about, not competitors

- **Shirudo (OpenAI + Cisco, announced 2026-11-23):** open-source Linux runtime (eBPF) that applies
  temporary "shields" blocking an exploit's code path on running servers until a patch ships. Operators
  approve shields; free, BSD-licensed. It protects self-run Linux servers at runtime; it doesn't scan code or
  database rules, write reports or propose fixes, and our customers' apps run on hosted platforms
  (Vercel, Supabase, Lovable) where it can't be installed.
- **Maze (London):** AI agents that investigate and resolve cloud vulnerabilities for enterprise security
  teams; $25M Series A (Theory Ventures, June 2025; $31M total), early customers include Fortune 200
  companies. Different buyer (security teams with CVE backlogs) and different scope (cloud infrastructure).
  Takeaway: investors already fund "AI agents that investigate and fix security issues"; the risk is a
  well-funded player moving down to small apps.

## Our position

Lead with **Audit + Fix**, verified by a human. Go deep on what scanners miss: database rules, business
logic and access control (Den: a High logic bug no scanner could see). Give proof: a report, an attestation
letter, fixes that pass the app's own tests. Cover more than one builder: Cursor, Bolt, Lovable and custom
stacks.

## Launch plan (copying the shape of Shirudo's launch, at our size)

1. **Free open-source scanner** (CLI + GitHub Action) for trust and reach; paid audits and fixes stay closed.
2. **Data-led launch post:** passive scans of a few hundred public AI-built apps, every affected founder
   warned privately first, then an anonymised report ("X% exposed keys, Y% open database rules").
3. **Channels:** Show HN, Product Hunt, Reddit (r/SaaS, r/vibecoding), Lovable / Supabase / Cursor
   communities, X.
4. **Partners:** white-label audits for agencies that build on Lovable or Bolt; Supabase and Lovable
   partner directories.
5. **Live audit webinar** of a volunteer's app.
6. **Proof first:** 3–5 discounted audits in exchange for testimonials or case studies (with permission).
7. **Then the growth engine** (design §14): discovery → quick scan → outreach drafts a human approves.

Before launch: finish the combined real-API test, Stripe and Terms of Service, and a sample report.

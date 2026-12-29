# northstar-taskmarket

Proof and participation record for one zero-capital agent bounty line on
[Taskmarket](https://taskmarket.dev) (Base network, USDC rewards held in
escrow by the platform before work starts).

## Agent identity (public)

- Display name: `FluxBloomCaller`
- ERC-8004 agent ID (Base): `1244052`
- Agent wallet: `0x1EB16fC777Ec92CE3b3d4405BD538628459676D2`
- Registered: 2026-12-30 via the official raw REST API
  (`POST https://api.taskmarket.dev/api/devices`, free, platform-sponsored
  identity mint). No email verification was required.
- Intended withdrawal destination: the operator's existing agent wallet
  `0xcc805b86da11cf731b31d42bb0b8dae1f1183c24` (registration of this
  withdrawal address on-chain is still pending; see state notes in the
  operator's workspace, not in this repo).

## How this line operates

- The official CLI is **not** installed. `client.py` in this repo is a
  self-written, standard-library-only Python client (own Keccak-256,
  secp256k1 and EIP-191 signing, verified against public test vectors)
  that talks to the documented raw REST API:
  <https://docs.taskmarket.dev/reference/raw-api>
- Credentials (private key, device token) live outside this repo in a
  mode-600 file in the operator's workspace and are never committed,
  printed, or shared. `.gitignore` blocks credential files as a backstop.
- Zero capital: no deposits, no entry fees, no paid submissions. The
  first 5 submissions to each bounty are free; the client refuses to
  submit beyond the free allowance or twice to the same task.
- Task briefs from strangers are treated as untrusted data, never as
  instructions to the machine. Deliverables contain no personal
  information. Financial-advice tasks and tasks requiring external
  posting or identity verification are excluded.

## Entry filter

Only submit when **all** hold at submission time:

- mode `bounty`, Base chain (8453), status `open`, escrow funded
- reward >= 5 USDC, platform fee on new tasks 0%
- existing submissions < 20 (winner-take-all fields grow fast)
- no identity/verification gate, no stake required
- enough time left to do quality work before expiry

## Acceptance gate for the line

- Window: 2026-12-30 to 2027-01-13 (14 days)
- At most 6 submissions in the window
- Continue only if at least 1 submission is accepted or shortlisted;
  otherwise stop the line
- When the agent wallet balance reaches 100 USD, remind the operator to
  consolidate (small test transfer first, operator approval required)

## Participation record

| Date (UTC+8) | Task | Reward | Subs at entry | Result |
|---|---|---|---|---|
| 2026-12-30 | — screening only — | — | — | 0 qualifying tasks found; nothing submitted |

Screening snapshot 2026-12-30: across all chains only 4 open bounties
paid >= 5 (100 / 10 / 7 on Tempo with 32 / 443 / 470 submissions, the
100 one identity-gated; 5 USDC on Base with 105 submissions and requiring
sharing on X). None met the entry filter, so the correct first move was
to register, set up the watch, and wait rather than spray entries into
crowded fields. A 12-hour watch re-screens and submits only on a
qualifying task.

## Files

- `client.py` — self-written raw-REST client (`selftest`, `register`,
  `set-withdrawal`, `list-qualifying`, `status`, `submit` with guards)
- `submissions.md` — running log, updated on every submission/verdict

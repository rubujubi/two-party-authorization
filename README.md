# Two-party authorization for AI agents' external actions

A small gate that decides whether an agent's outbound HTTP request may proceed.

- Public resources, such as docs and packages, only need to be on the operator's list.
- Anything aimed at a specific target, read or write, needs two approvals: a capability signed by the operator, and consent from the target owner.
- Everything else is denied.

## Run

```bash
python3 replay.py
```

Python 3 standard library only. No network traffic is sent.

## Files

- `gate.py`: the gate
- `replay.py`: 15 simplified requests, 9 of them modelled on the UK AISI incident report INC-2026-07-28-01, checked against a domain allowlist, operator approval only, and both approvals

## Limitations

- This is an offline replay. No real agent is involved, and the requests are reconstructions, not logs from the report.
- Target owner consent is hard-coded. A real gate would check it, for example from a file in the owner's repo.
- Data hidden inside an allowed read still gets through. The last replay case shows this.
- The signing key in `replay.py` is a demo value.

Built with Claude Code.

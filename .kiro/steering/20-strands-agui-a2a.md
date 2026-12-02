---
inclusion: fileMatch
fileMatchPattern: ["agents/**/*.py", "packages/**/*.py", "frontend/**/*.{ts,tsx}"]
---

# Strands, AG-UI, and A2A Rules

- Create apps with `FastAPI(telemetry={"auto_configure": False})`. ADOT configures telemetry.
- `/ping` is read-only. It must never mutate `time_of_last_update` or any other state.
- Prevent HTTP 409 (`-32054`) on concurrent calls: guard each session with an `asyncio.Lock` and derive session IDs deterministically from the actor and conversation, so retries map to the same session.
- The runtime session header value must be at least 33 characters. Pad or derive IDs accordingly and test the boundary (32 fails, 33 passes).
- A2UI 1.0 payloads use server-side data binding. Never emit `themeprimaryColor`.
- AG-UI 1.0 events only. Do not invent event types.
- Python 3.12+, type hints on public functions, `async` for I/O.

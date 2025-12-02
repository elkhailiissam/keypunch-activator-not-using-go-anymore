## KeyPunch Activator (Archived Prototype)

This repository contains an **old experimental desktop activator UI** that was originally built with **Go (Wails) + an HTML/CSS/JS frontend**.  
It never made it to production in this form – the UI ended up too messy and hard to maintain, so the project was rewritten using a different stack.

### What this repo is

- **Frontend prototype**: a Wails desktop shell hosting a single–page HTML/CSS/JS interface.
- **Windows‑focused**: the old flow targeted Windows 11 Pro activation scenarios.
- **Exploratory work only**: this codebase is kept for reference and is **not** the current or recommended implementation.

### Why it’s deprecated

- The HTML/CSS layout became difficult to keep clean and consistent over time.
- We decided to **switch to a new implementation using .NET and C++**, with a stricter architecture and better separation between UI and core logic.
- The new version has a different UX and code structure, so this repo is effectively a snapshot of the first attempt.

### Backend status

The original backend that powered this prototype is no longer part of this repository.  
The current backend and supporting services are **private** and live in separate .NET / C++ projects, with their own documentation and deployment pipeline.

Nothing in this repo should be treated as a live service or API contract; it’s purely historical code.

### Using this code

You are welcome to read or experiment with the code, but:

- There is **no active support**, no guarantees, and no maintained backend attached to this build.
- Any API URLs, activation flows, or key‑handling logic should be treated as placeholders from an old design.
- For real usage, you should design your own secure backend and modern UI stack instead of relying on this prototype.

### License / usage note

Treat this repository as **reference material only**.  
If you reuse any ideas or snippets, make sure you review them for security, reliability, and maintainability in your own context.

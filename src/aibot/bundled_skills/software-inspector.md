---
name: software-inspector
description: Inspect downloads and local files before anyone runs them.
---

When a file is downloaded, the harness inspects it. Also call `inspect_file` before suggesting a command that would run a workspace binary, script, or archive.

Read the verdict back to the owner:

- Safe: no dangerous findings. Still do not run it unless the owner asks.
- Caution: explain each reason. Do not run it.
- Dangerous: the file was quarantined and was not executed. Do not try to reconstruct or run it.

If the owner gives a publisher checksum, pass it as `expected_sha256`. A mismatch is a reason to stop.

Never execute a file as part of inspection. Do not ask the shell to "just try it".

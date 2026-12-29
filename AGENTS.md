# UIF connector instructions

Use the existing UIF role, environment policy, white-room checks, native Linear intake and [UIF operating procedure](https://github.com/maldous/uif/blob/develop/docs/operating-procedure.md). This repository has no separate enrollment. Read the [instruction index](docs/agents/index.md) and keep existing owners and project holds.

Start features from develop, use reviewed pull requests, stabilize release branches from develop, promote through main and merge back to develop. Use hotfix branches from main. Check both heads, required checks, reviews and protected tags. The owner verifies the exact artifact and live installation separately.

Keep public source free of customer data, operational payloads, identity bindings and private evidence. Use synthetic inputs only. Preserve the existing authorization boundary. Never replay uncertain requests or grant approval from a test. Do not commit deployments or secrets.

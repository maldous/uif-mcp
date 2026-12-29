# Connector release and qualification

The UIF release owner builds on CPython 3.12 for Linux x86-64. Run the source checks from the root with bytecode disabled.

```sh
python3 -B tools/check_bindings.py
python3 -B -m unittest discover -s tests
python3 -B tools/release.py "$(git rev-parse HEAD)" /path/to/new-output
```

Repeat in a second clean directory and compare both files. The executable digest excludes documentation and Git metadata. The release record includes provenance and the hash of the approved Operations wheel lock. The existing Operations bundle supplies those dependencies after verification. Compare its lock with requirements.lock before installation.

Use tools/contract.py with a clean, reviewed UIF source checkout and verified dependencies to exercise the public transport against the real versioned adapter and isolated stores. The test checks closed scope, projection, shutdown, the tool inventory, inert requests, retries and status reopening. Synthetic credentials stay inside the test process.

The private release owner verifies the connector digest against the protected release, checks the host API and installs the pin following [UIF Operations](https://github.com/maldous/uif/blob/develop/docs/operations/remote.md). Treat the connector as trusted code in the host process. Verify the loaded hash and independent observer before checking live discovery.

Run tools/qualification.py with the release directory, verified UIF zip application, verified Operations manifest and private remote configuration. Store output privately. Supply --previous with the last owner-reviewed result to compare. Supply only independently verified inputs. The comparison detects changed executable code, dependencies, runtime, test harness and identity scope. Review semantic changes, live grants and deployment conditions independently. Reuse requires evidence from the applicable reviewed test and an owner decision.

For every deployment verify the exact instance, authenticated discovery, permitted reads, denial, original receipt continuity and fresh acceptance across observer refreshes. The current owner contract still requires 29 inert qualification pairs on a new revision and original cancellation readback. Reuse existing IDs on identical retries. Record separate load, recovery and formal decisions under the existing owners. The comparison grants no pass.

If the pair fails, stop remote admission and use the owner’s retained release, pin, configuration and evidence preimages under rollback authority. Verify the actual successor and original journal. Never restore old receipts as a new deployment verdict.

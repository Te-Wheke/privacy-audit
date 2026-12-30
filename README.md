# Privacy Audit

**A read-only audit for AI that installs itself.**

AI is arriving on personal computers through update channels nobody
reviewed: desktop apps that auto-update with new on-device models, vendor
package sources added once and trusted forever, local models downloaded
from strangers that can carry executable code. Privacy Audit is
committed to identifying new artificial-intelligence developments that
are secretly installed via OTA updates, and local models carrying
malware people may unknowingly install.

It is one shell script. It makes **no network connections**, uploads
nothing, changes nothing, and writes its report to your own disk. Read
it before you run it — that is the point.

## The three questions it answers

1. **What AI arrived since I last trusted this machine?**
   `--baseline` snapshots your packages, services, autostart entries,
   listening sockets, browser extensions, update sources and model
   files. Later runs diff against it, so an OTA-installed AI feature
   shows up as an unapproved change, not a surprise.
2. **Which update channels could install AI without asking me?**
   Third-party apt sources, snap/flatpak auto-refresh, unattended
   upgrades, firmware update devices, recently changed services.
3. **Are the models I downloaded carrying code?**
   Pickle files are inspected opcode-by-opcode **without executing
   them** and flagged for dangerous imports (`os.system` and friends).
   GGUF and safetensors headers are validated. Code shipped beside
   weights (`trust_remote_code`) is flagged. Community-publisher models
   are named so you can verify provenance.

Plus the general privacy surface: microphone/camera capture right now,
recording streams, listening ports and who owns them, firewall and
disk-encryption state, Secure Boot, SSH exposure and authorized keys,
local-AI containment (is your Ollama bound to localhost? is cloud
disabled?), persistence mechanisms, and optional ClamAV scanning.

## Quickstart

Download the script from a release, verify its SHA-256 against the
published checksum, read it, then:

```bash
chmod +x privacy-audit.sh
./privacy-audit.sh            # full audit + baseline diff
./privacy-audit.sh --baseline # bless today as the trusted state
./privacy-audit.sh --malware  # also run ClamAV over home (slow)
./privacy-audit.sh --hash-models  # hash model files into baseline
```

Run it plain first and review what changed **before** refreshing the
baseline. Blessing a state you have not reviewed defeats the purpose.
Some sections see more with `sudo`, but run the baseline as your normal
user so it lives in your home directory.

## Born on a real machine

This tool was built and first run on its author's own Linux PC. The
first audit found a root-level web admin panel listening on all
interfaces, the firewall inactive, an SSH rule open to anywhere, and a
local AI service one restart away from exposing its unauthenticated API
to the whole network. All fixed the same night: warnings fell from 183
to 25, and the hardened state became the baseline. The remaining
warnings were mostly model-provenance notes — which is the tool working
as intended.

## What it cannot prove

Printed in every report, because honesty is the feature:

- That no malware exists — only that these checks found no sign.
- That nothing listened earlier — mic/camera checks are "right now".
- Anything about your phone, TV, router, or other devices.
- Firmware or hardware-level implants.
- That an OTA update was benign — only that its changes are listed
  against your baseline for you to judge.
- That a data-only model (GGUF/safetensors) is honest — weights can be
  poisoned even when the format cannot execute code.

## Roadmap

- Collectors for macOS and Windows writing the same report format.
- Android permission audit; iOS App Privacy Report guidance.
- Router/DNS layer for devices that cannot run an agent.
- Scheduled runs with change alerts; signed baselines.
- Community publisher/digest allowlist for model provenance.

## Licence

Dual-licensed, your choice: the **KT License** (kaitiakitanga-based,
see `LICENSE-KT` and https://github.com/Te-Wheke/KT-License) or
**Apache-2.0** (see `LICENSE-APACHE`). Data sovereignty is not a
feature of this tool; it is the reason it exists.

# Changelog

## v0.3.0 — 2026-12-31
- Secure Boot disabled now warns.
- Listening-port exposure filter excludes loopback stub DNS,
  multicast, and container/VM bridges; known-port guide added
  (22 SSH, 80/443 web, 10000 Webmin, 5353 mDNS, 3702 WS-Discovery).
- Ollama service override binding 0.0.0.0 warns even when the
  running socket is localhost; OLLAMA_NO_CLOUD checked.
- Model scan prunes dependency trees and caches; `.bin` and `.pth`
  only treated as models when they start like a pickle/zip;
  Ollama JSON manifests and Python lib2to3 grammar pickles excluded.
- Browser extension checks include snap Firefox profile.
- Provenance wording: a library-style name does not prove origin.

## v0.2.0 — 2026-12-31
- Mission: identify AI secretly installed via OTA and local models
  carrying malware.
- OTA/update-channel audit: third-party apt sources, unattended
  upgrades, snap/flatpak refresh, fwupd devices, recent packages.
- Model-file malware scanner: pickle opcode inspection without
  execution, GGUF/safetensors validation, code-beside-weights and
  trust_remote_code warnings, Ollama publisher provenance.
- Baseline diff: snapshot inventory, flag unapproved changes.

## v0.1.0 — 2026-12-31
- Read-only Linux audit: mic/camera capture, AI/voice processes,
  Ollama containment, network exposure, persistence, SSH, accounts,
  browser extensions, optional ClamAV.

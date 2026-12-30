#!/usr/bin/env bash
# Privacy Audit v0.3 — Linux
#
# MISSION: identify AI that arrives without the owner's clear consent —
# secretly installed via OTA/system/app updates, bundled into other
# software, or hidden inside local model files people unknowingly
# download — and validate privacy/local security with evidence.
#
# Read-only local privacy / security audit.
# - Makes NO network connections of its own.
# - Uploads nothing. The report stays on this machine.
# - Changes nothing except its own report/baseline files.
# - Some checks see more with sudo (process names for sockets,
#   other users' mic/camera use). Run it plain first; re-run with
#   sudo only if you want the deeper view.
#
# Usage:
#   ./privacy-audit.sh               audit + diff vs baseline
#   ./privacy-audit.sh --baseline    save today's inventory as
#                                         the trusted baseline, then audit
#   ./privacy-audit.sh --malware     also run ClamAV on home (slow)
#   ./privacy-audit.sh --hash-models hash model files (slow, GBs)
#   ./privacy-audit.sh --help
#
# How secret-AI detection works: an OTA update cannot be judged in
# isolation — it is judged against a baseline. Save a baseline when
# the machine is in a state you trust; every later run lists what is
# NEW (packages, services, ports, models, extensions, AI apps), so
# an AI feature slipped in by an update shows up as a change you
# never approved.
#
# Honest limit: no scanner can prove a device is 100% clean or that
# nothing is listening. This finds evidence and exposure; absence of
# evidence is not proof of absence.

set -u

VERSION="0.3"
MALWARE_SCAN=0
MAKE_BASELINE=0
HASH_MODELS=0
for arg in "$@"; do
  case "$arg" in
    --malware) MALWARE_SCAN=1 ;;
    --baseline) MAKE_BASELINE=1 ;;
    --hash-models) HASH_MODELS=1 ;;
    --help|-h)
      sed -n '2,38p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "Unknown option: $arg (try --help)"; exit 2 ;;
  esac
done
BASELINE_DIR="${HOME}/.local/share/privacy-audit"
BASELINE_FILE="${BASELINE_DIR}/baseline.txt"

STAMP="$(date +%Y%m%d-%H%M%S)"
REPORT="${HOME}/privacy-audit-${STAMP}.txt"
WARNINGS=0
NOTES=0

# Everything printed also lands in the report file.
exec > >(tee "$REPORT") 2>&1

section() { printf '\n============================================================\n%s\n============================================================\n' "$1"; }
ok()      { printf '[OK]    %s\n' "$1"; }
info()    { printf '[INFO]  %s\n' "$1"; NOTES=$((NOTES+1)); }
warn()    { printf '[WARN]  %s\n' "$1"; WARNINGS=$((WARNINGS+1)); }
have()    { command -v "$1" >/dev/null 2>&1; }

run() {
  # run "label" command args...
  local label="$1"; shift
  printf '\n--- %s\n$ %s\n' "$label" "$*"
  "$@" 2>&1 || printf '(command exited %s — may need sudo, or not apply here)\n' "$?"
}

inventory() {
  # Sorted, stable inventory of everything an OTA update or a
  # drive-by install could change. Baseline diff = secret-install radar.
  {
    if have dpkg-query; then
      dpkg-query -W -f='PKG ${Package} ${Version}\n' 2>/dev/null
    fi
    if have snap; then snap list 2>/dev/null | awk 'NR>1 {print "SNAP", $1, $2}'; fi
    if have flatpak; then flatpak list --app --columns=application,version 2>/dev/null | awk '{print "FLATPAK", $1, $2}'; fi
    if have systemctl; then
      systemctl list-unit-files --state=enabled --no-legend 2>/dev/null | awk '{print "SERVICE", $1}'
      systemctl --user list-unit-files --state=enabled --no-legend 2>/dev/null | awk '{print "USER-SERVICE", $1}'
    fi
    ls "${HOME}/.config/autostart" 2>/dev/null | sed 's/^/AUTOSTART /'
    crontab -l 2>/dev/null | grep -vE '^\s*(#|$)' | sed 's/^/CRON /'
    if have ss; then
      ss -tuln 2>/dev/null | awk 'NR>1 {print "LISTEN", $1, $5}' | sort -u
    fi
    if have ollama; then
      ollama list 2>/dev/null | awk 'NR>1 {print "OLLAMA-MODEL", $1, $2}'
    fi
    # Local model files anywhere in home (path + size; hash optional)
    find "${HOME}" -path "${HOME}/.cache" -prune -o -type f \
      \( -iname '*.gguf' -o -iname '*.safetensors' -o -iname '*.onnx' \
         -o -iname '*.pt' -o -iname '*.pth' -o -iname '*.ckpt' \
         -o -iname '*.pkl' -o -iname '*.pickle' -o -iname '*.joblib' \) \
      -printf 'MODELFILE %p %s\n' 2>/dev/null
    if [ "$HASH_MODELS" -eq 1 ]; then
      find "${HOME}" -path "${HOME}/.cache" -prune -o -type f \
        \( -iname '*.gguf' -o -iname '*.safetensors' -o -iname '*.onnx' \
           -o -iname '*.pt' -o -iname '*.pth' -o -iname '*.ckpt' \
           -o -iname '*.pkl' -o -iname '*.pickle' -o -iname '*.joblib' \) \
        -exec sha256sum {} + 2>/dev/null | sed 's/^/MODELHASH /'
    fi
    for d in "${HOME}/.config/google-chrome/Default/Extensions" \
             "${HOME}/.config/chromium/Default/Extensions" \
             "${HOME}/.config/BraveSoftware/Brave-Browser/Default/Extensions"; do
      ls "$d" 2>/dev/null | sed 's/^/EXTENSION /'
    done
    # Known local-AI app footprints
    for d in .ollama .lmstudio .cache/lm-studio .jan .gpt4all \
             ComfyUI stable-diffusion-webui text-generation-webui \
             .cache/huggingface; do
      [ -e "${HOME}/${d}" ] && echo "AIAPP ${d}"
    done
    # Package sources an OTA could come from
    ls /etc/apt/sources.list.d 2>/dev/null | sed 's/^/APT-SOURCE /'
    if have sha256sum; then
      sha256sum /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null \
        | sed 's/^/APT-SOURCE-HASH /'
    fi
    [ -f "${HOME}/.ssh/authorized_keys" ] && \
      echo "SSHKEYS $(grep -cE '^(ssh-|ecdsa-|sk-)' "${HOME}/.ssh/authorized_keys" 2>/dev/null || echo 0)"
  } | sort
}

echo "Privacy Audit v${VERSION} — $(date)"
echo "Host: $(hostname 2>/dev/null || echo unknown)   User: $(id -un)   UID: $(id -u)"
echo "Report file: $REPORT"
echo "This audit is read-only and makes no network connections."

section "1. System basics"
if [ -r /etc/os-release ]; then grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release; fi
run "Kernel" uname -a
run "Uptime" uptime
run "Who is logged in" who
if [ -f /var/run/reboot-required ]; then
  warn "A reboot is required (likely a pending kernel/security update)."
else
  ok "No pending reboot flag."
fi
if have apt; then
  UPGRADABLE="$(apt list --upgradable 2>/dev/null | grep -c upgradable || true)"
  info "Packages with updates available (per last apt update): ${UPGRADABLE:-unknown}. Run 'sudo apt update && apt list --upgradable' for a fresh count."
fi

section "2. Disk encryption & Secure Boot"
if have lsblk; then
  run "Block devices (look for crypto_LUKS)" lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINTS
  if lsblk -o FSTYPE 2>/dev/null | grep -q crypto_LUKS; then
    ok "LUKS disk encryption detected."
  else
    warn "No LUKS encryption detected. If this disk is stolen, files may be readable."
  fi
fi
if have mokutil; then
  run "Secure Boot state" mokutil --sb-state
  if mokutil --sb-state 2>/dev/null | grep -qi 'disabled'; then
    warn "Secure Boot is DISABLED. Boot-chain tampering would not be caught."
  fi
else
  info "mokutil not installed; Secure Boot state not checked."
fi

section "3. Firewall"
if have ufw; then
  UFW_OUT="$(ufw status 2>&1 || true)"
  echo "$UFW_OUT"
  case "$UFW_OUT" in
    *"Status: active"*) ok "UFW firewall is active." ;;
    *"Status: inactive"*) warn "UFW firewall is INACTIVE." ;;
    *) info "UFW state unclear without sudo. Check: sudo ufw status verbose" ;;
  esac
else
  info "ufw not found. Check your firewall another way (nft list ruleset / firewalld)."
fi

section "4. Network exposure — listening ports"
echo "Ports listening on 127.0.0.1 / ::1 are reachable only from this PC."
echo "Ports on 0.0.0.0 / [::] are reachable from your network (and the"
echo "internet, if your router forwards them)."
if have ss; then
  run "Listening TCP/UDP sockets" ss -tulnp
  EXPOSED="$(ss -tuln 2>/dev/null | grep -E '0\.0\.0\.0:|\[::\]:|\*:' | grep -vE '127\.0\.0\.|\[::1\]|239\.|ff02|virbr0|docker0|br-' || true)"
  if [ -n "$EXPOSED" ]; then
    warn "Services listening on ALL interfaces — review each one:"
    echo "$EXPOSED"
  else
    ok "No services listening on all interfaces."
  fi
  run "Established connections right now" ss -tunp state established
  echo
  echo "Known-port guide: 22=SSH, 80/443=web server (nginx/apache),"
  echo "10000=Webmin root admin panel (miniserv.pl) — high value target,"
  echo "5353=mDNS/Avahi discovery, 3702=WS-Discovery (python3 often ="
  echo "a device-discovery service; identify it with: ps -fp <pid>),"
  echo "631=CUPS printing, 9050=Tor SOCKS, 5037=Android adb."
else
  warn "ss not found (iproute2). Network exposure not checked."
fi

section "5. DNS — who sees the names of sites you visit"
if have resolvectl; then run "DNS configuration" resolvectl status; fi
run "/etc/resolv.conf" cat /etc/resolv.conf
if have nmcli; then
  printf '\n--- NetworkManager DNS\n'
  nmcli dev show 2>/dev/null | grep -iE 'IP4.DNS|IP6.DNS' || echo "(none shown)"
fi
info "If DNS points at your router/ISP, they can log lookups. A local resolver (Pi-hole/AdGuard Home) or encrypted DNS changes who sees them."

section "6. Microphone & camera — is anything capturing RIGHT NOW?"
echo "Method: walk /proc/*/fd for open capture devices"
echo "(/dev/snd/pcm*c = mic capture, /dev/video* = camera), then ask"
echo "the audio server which apps hold recording streams."
echo "Note: PipeWire/PulseAudio usually owns the hardware, so the"
echo "audio-server stream list is what names the actual app."
if have python3; then
  python3 - <<'PYEOF'
import os, glob
found = []
for fd_dir in glob.glob('/proc/[0-9]*/fd'):
    pid = fd_dir.split('/')[2]
    try:
        entries = os.listdir(fd_dir)
    except (PermissionError, FileNotFoundError):
        continue
    for fd in entries:
        try:
            target = os.readlink(os.path.join(fd_dir, fd))
        except OSError:
            continue
        kind = None
        if target.startswith('/dev/video'):
            kind = 'CAMERA'
        elif target.startswith('/dev/snd/pcm') and target.endswith('c'):
            kind = 'MIC-CAPTURE'
        if kind:
            try:
                with open(f'/proc/{pid}/comm') as f:
                    name = f.read().strip()
            except OSError:
                name = '?'
            found.append((kind, pid, name, target))
if found:
    for kind, pid, name, target in sorted(set(found)):
        print(f'[WARN]  {kind} open by PID {pid} ({name}) -> {target}')
else:
    print('[OK]    No process holds a mic-capture or camera device open.')
    print('        (Without sudo, other users\' processes are invisible.)')
PYEOF
else
  info "python3 not found; /proc device check skipped."
fi
if have pactl; then
  printf '\n--- Recording streams (pactl source-outputs)\n'
  STREAMS="$(pactl list source-outputs 2>/dev/null | grep -E 'application.name|media.name|application.process.id' || true)"
  if [ -n "$STREAMS" ]; then
    warn "Apps currently holding a recording stream:"
    echo "$STREAMS"
  else
    ok "No recording streams held by any app."
  fi
else
  info "pactl not found; audio-server stream check skipped."
fi
run "Sound/camera device nodes" ls -l /dev/snd /dev/video0 /dev/video1

section "7. AI / voice-assistant processes"
printf '\n--- Processes matching AI/voice keywords\n'
AI_PROCS="$(ps -eo pid,lstart,comm,args 2>/dev/null | grep -iE 'ollama|whisper|vosk|deepspeech|piper|speech|tts|stt|chatgpt|openai|gemini|copilot|alexa|assistant|wakeword|porcupine|codex|claude|cursor|grok' | grep -v grep | grep -v privacy-audit | cut -c1-200 || true)"
if [ -n "$AI_PROCS" ]; then
  info "AI/voice-related processes running (not automatically bad — know what each is):"
  echo "$AI_PROCS" | head -30
  AI_COUNT="$(printf '%s\n' "$AI_PROCS" | wc -l)"
  [ "$AI_COUNT" -gt 30 ] && echo "  ...and $((AI_COUNT-30)) more (mostly helper/renderer processes of the same apps)"
else
  ok "No AI/voice-assistant processes matched."
fi

section "8. Local AI (Ollama) containment"
if have ollama; then
  run "Ollama version" ollama --version
  run "Downloaded models" ollama list
  if have ss; then
    OLLAMA_SOCK="$(ss -tlnp 2>/dev/null | grep 11434 || true)"
    echo "Ollama socket: ${OLLAMA_SOCK:-not listening}"
    case "$OLLAMA_SOCK" in
      *127.0.0.1:11434*) ok "Ollama bound to localhost only." ;;
      *0.0.0.0:11434*|*'[::]:11434'*) warn "Ollama is exposed beyond this PC. Set OLLAMA_HOST=127.0.0.1:11434." ;;
      "") info "Ollama API not listening right now." ;;
    esac
  fi
  if have systemctl; then
    printf '\n--- Ollama service environment overrides\n'
    systemctl cat ollama 2>/dev/null | grep -E '^Environment' || echo "(no Environment overrides found)"
    if systemctl cat ollama 2>/dev/null | grep -qE 'OLLAMA_HOST=(0\.0\.0\.0|\[::\])'; then
      warn "Ollama SERVICE is configured OLLAMA_HOST=0.0.0.0 — when the service (re)starts, its unauthenticated API is exposed to your whole network, even if it is localhost-only right now. Change it to 127.0.0.1:11434."
    fi
    if systemctl cat ollama 2>/dev/null | grep -q 'OLLAMA_NO_CLOUD=1'; then
      ok "OLLAMA_NO_CLOUD=1 is set (cloud models + web search disabled)."
    else
      warn "OLLAMA_NO_CLOUD=1 not found in the service. Cloud models may still be usable."
    fi
  fi
else
  info "Ollama not installed (or not on PATH)."
fi

section "9. Persistence — what starts by itself"
if have systemctl; then
  run "Enabled system services" systemctl list-unit-files --state=enabled --no-pager
  run "Enabled user services" systemctl --user list-unit-files --state=enabled --no-pager
fi
printf '\n--- Desktop autostart entries\n'
ls -la "${HOME}/.config/autostart" 2>/dev/null || echo "(none)"
printf '\n--- Your crontab\n'
crontab -l 2>/dev/null || echo "(no crontab)"
printf '\n--- User systemd units\n'
ls -la "${HOME}/.config/systemd/user" 2>/dev/null || echo "(none)"
info "Review anything here you don't recognise. Persistence is how malware survives reboot."

section "10. SSH exposure"
if have sshd; then
  printf '\n--- Effective sshd settings (may need sudo)\n'
  SSHD_T="$(sshd -T 2>/dev/null | grep -E '^(port|passwordauthentication|permitrootlogin|pubkeyauthentication) ' || true)"
  if [ -n "$SSHD_T" ]; then
    echo "$SSHD_T"
    echo "$SSHD_T" | grep -q 'passwordauthentication yes' && \
      warn "SSH password login is ON. Key-only login is much safer, especially if port-forwarded."
    echo "$SSHD_T" | grep -q 'permitrootlogin yes' && \
      warn "SSH root login is ON. Turn it off."
  else
    info "Could not read sshd config without sudo. Check: sudo sshd -T | grep -E 'password|permitroot'"
  fi
fi
if [ -f "${HOME}/.ssh/authorized_keys" ]; then
  KEYS="$(grep -cE '^(ssh-|ecdsa-|sk-)' "${HOME}/.ssh/authorized_keys" || true)"
  info "authorized_keys holds ${KEYS} key(s). Every one of them can log in as you — know whose they are."
  run "SSH directory permissions" ls -ld "${HOME}/.ssh" "${HOME}/.ssh/authorized_keys"
else
  info "No ~/.ssh/authorized_keys file."
fi
info "Remember: a router port-forward makes SSH internet-facing. The audit cannot see your router — check its forwarding/UPnP page yourself."

section "11. Accounts"
printf '\n--- Accounts with UID 0 (full root power)\n'
awk -F: '$3==0 {print $1}' /etc/passwd
printf '\n--- Human accounts (UID >= 1000)\n'
awk -F: '$3>=1000 && $3<65534 {print $1" (UID "$3") shell="$7}' /etc/passwd
if have last; then run "Recent logins" last -n 10;
elif have lastlog; then run "Last logins per account" lastlog;
else info "No last/lastlog available; login history not checked."; fi

section "12. Browser extensions (a common listening/tracking vector)"
for d in \
  "${HOME}/.config/google-chrome/Default/Extensions" \
  "${HOME}/.config/chromium/Default/Extensions" \
  "${HOME}/.config/BraveSoftware/Brave-Browser/Default/Extensions" \
  "${HOME}/snap/firefox/common/.mozilla/firefox" \
  "${HOME}/.mozilla/firefox"; do
  if [ -d "$d" ]; then
    printf '\n--- %s\n' "$d"
    ls "$d" 2>/dev/null | head -50
  fi
done
info "Extension IDs above. Remove any you don't recognise — extensions can read pages, mic (with permission), and keystrokes in forms."

section "13. Recently added executables in home (30 days)"
printf '\n--- Executable files modified in the last 30 days (max 50)\n'
find "${HOME}" \( -path "${HOME}/.cache" -o -name node_modules -o -name .venv -o -name venv -o -name site-packages -o -path "${HOME}/.nvm" -o -path "${HOME}/.gradle" \) -prune -o -type f -executable -mtime -30 -print 2>/dev/null | head -50
info "New executables you didn't install deserve a hard look."

section "14. Malware scanners"
for tool in clamscan rkhunter chkrootkit lynis; do
  if have "$tool"; then ok "$tool is installed."; else info "$tool not installed."; fi
done
echo
echo "Suggested (install only from your distro repos):"
echo "  sudo apt install clamav rkhunter lynis"
echo "  sudo freshclam && clamscan -r --infected ~/Downloads ~"
echo "  sudo rkhunter --check        # rootkit check"
echo "  sudo lynis audit system      # hardening audit"
if [ "$MALWARE_SCAN" -eq 1 ]; then
  if have clamscan; then
    run "ClamAV scan of home (infected files only)" clamscan -r --infected --exclude-dir="${HOME}/.cache" "${HOME}"
  else
    warn "--malware requested but clamscan is not installed."
  fi
fi

section "15. OTA / update channels — where secret AI could arrive"
echo "An AI feature installed by an update is still installed. These"
echo "are the channels that can change your system without you"
echo "explicitly installing anything new."
printf '\n--- Third-party package sources\n'
ls -la /etc/apt/sources.list.d 2>/dev/null || echo "(none)"
SRC_COUNT="$(ls /etc/apt/sources.list.d 2>/dev/null | wc -l)"
if [ "$SRC_COUNT" -gt 0 ]; then
  info "${SRC_COUNT} extra apt source file(s). Each is a publisher who can push code to you via updates — know every one."
fi
printf '\n--- Automatic updates\n'
if have systemctl; then
  echo "unattended-upgrades: $(systemctl is-enabled unattended-upgrades 2>/dev/null || echo unknown)"
fi
grep -hE 'APT::Periodic::|Unattended-Upgrade::' \
  /etc/apt/apt.conf.d/20auto-upgrades \
  /etc/apt/apt.conf.d/50unattended-upgrades 2>/dev/null | head -20 \
  || echo "(no auto-upgrade config found)"
if have snap; then
  run "Snap packages (auto-refresh by design)" snap list
  run "Snap refresh schedule" snap refresh --time
fi
if have flatpak; then
  run "Flatpak remotes" flatpak remotes
  run "Flatpak apps" flatpak list --app
fi
if have fwupdmgr; then
  run "Firmware devices (fwupd/LVFS)" fwupdmgr get-devices
  info "Firmware updates are OTA too. Review 'fwupdmgr get-updates' before applying any."
else
  info "fwupdmgr not installed; firmware update channel not checked."
fi
printf '\n--- Recently installed/upgraded packages (dpkg log)\n'
grep -hE ' (install|upgrade) ' /var/log/dpkg.log 2>/dev/null | tail -30 \
  || echo "(dpkg log not readable)"
printf '\n--- AI-related packages present\n'
AI_PKGS=""
if have dpkg; then
  AI_PKGS="$(dpkg -l 2>/dev/null | grep -iE 'ollama|whisper|speech|assistant|copilot|gemini|chatgpt|openai|tensorflow|pytorch|onnx|transformers|vosk|deepspeech' || true)"
fi
if [ -n "$AI_PKGS" ]; then
  info "AI-related system packages (know why each is here):"
  echo "$AI_PKGS"
else
  ok "No AI-related system packages matched."
fi
printf '\n--- Systemd units / autostart changed in last 30 days\n'
find /etc/systemd/system "${HOME}/.config/systemd/user" \
     "${HOME}/.config/autostart" -type f -mtime -30 2>/dev/null | head -30
echo "(end of list — anything above arrived or changed recently)"

section "16. Local model files — malware hiding in weights"
echo "A model file is not always data. Pickle-based formats"
echo "(.pkl/.pt/.pth/.ckpt/.joblib, some .bin) can EXECUTE code when"
echo "loaded — before any inference. GGUF and safetensors are"
echo "data-only by design. This scan reads pickle opcodes WITHOUT"
echo "executing them, checks format magic bytes, and flags code"
echo "shipped alongside weights (trust_remote_code risk)."
if have ollama; then
  printf '\n--- Ollama model provenance\n'
  PROV_OUT="$(ollama list 2>/dev/null | awk 'NR>1 {print $1}' | while read -r m; do
    case "$m" in
      *:cloud*) echo "[WARN]  $m is a CLOUD model — prompts leave this PC." ;;
      */*)      echo "[WARN]  $m is a COMMUNITY model (namespace before /). Verify the publisher; official library models have no namespace." ;;
      *)        echo "[INFO]  $m (library or local-build name — origin not proven by the name; record its digest)" ;;
    esac
  done)"
  echo "$PROV_OUT"
  PROV_WARNS="$(printf '%s\n' "$PROV_OUT" | grep -c '^\[WARN\]' || true)"
  WARNINGS=$((WARNINGS + PROV_WARNS))
fi
if have python3; then
  MODEL_SCAN_OUT="$(python3 - <<'PYEOF'
import os, sys, json, struct, zipfile, pickletools

HOME = os.path.expanduser('~')
PRUNE = {'.cache', 'snap', '.gradle', '.nvm', '.pyenv', 'node_modules',
         '.venv', 'venv', 'site-packages', '__pycache__',
         'manifests', 'lib2to3'}  # ollama JSON manifests; python grammar pickles
MODEL_EXTS = {'.gguf', '.safetensors', '.onnx', '.pt', '.pth',
              '.ckpt', '.pkl', '.pickle', '.joblib'}
DANGER_ROOTS = {'os', 'posix', 'nt', 'subprocess', 'socket', 'urllib',
                'requests', 'http', 'shutil', 'ctypes', 'importlib',
                'runpy', 'code', 'codeop', 'pty', 'webbrowser',
                'ftplib', 'smtplib', 'telnetlib', 'paramiko',
                'multiprocessing', '__builtin__', 'builtins'}
DANGER_CALLS = {'system', 'popen', 'exec', 'eval', 'compile', 'open',
                '__import__', 'getoutput', 'Popen', 'urlopen', 'connect'}
MAX_PICKLE_BYTES = 64 * 1024 * 1024

def pickle_imports(data):
    """List globals a pickle references, without executing anything."""
    found = set()
    try:
        for op, arg, _pos in pickletools.genops(data):
            if op.name in ('GLOBAL', 'STACK_GLOBAL') and arg:
                found.add(str(arg).replace('\n', '.'))
            elif op.name in ('SHORT_BINUNICODE', 'BINUNICODE', 'UNICODE') \
                    and isinstance(arg, str):
                root = arg.split('.')[0]
                if root in DANGER_ROOTS or arg in DANGER_CALLS:
                    found.add(arg)
    except Exception as e:
        return found, f'unparseable pickle ({e.__class__.__name__})'
    return found, None

def scan_pickle(path):
    imports, err = set(), None
    try:
        if zipfile.is_zipfile(path):  # modern .pt is a zip of pickles
            with zipfile.ZipFile(path) as z:
                for name in z.namelist():
                    if name.endswith('.pkl'):
                        data = z.read(name)[:MAX_PICKLE_BYTES]
                        i, e = pickle_imports(data)
                        imports |= i
                        err = err or e
        else:
            with open(path, 'rb') as f:
                data = f.read(MAX_PICKLE_BYTES)
            imports, err = pickle_imports(data)
    except OSError as e:
        err = str(e)
    return imports, err

files = []
for root, dirs, names in os.walk(HOME):
    dirs[:] = [d for d in dirs
               if d not in PRUNE and os.path.join(root, d) != os.path.join(HOME, '.cache')]
    for n in names:
        ext = os.path.splitext(n)[1].lower()
        p = os.path.join(root, n)
        if ext == '.pth':
            # .pth is also Python's path-config text file. Only a
            # model if it starts like a pickle or zip archive.
            try:
                with open(p, 'rb') as fh:
                    head = fh.read(4)
            except OSError:
                head = b''
            if head[:1] == b'\x80' or head[:2] == b'PK':
                files.append(p)
        elif ext in MODEL_EXTS:
            files.append(p)
        elif ext == '.bin' and any(k in p.lower() for k in
                                   ('model', 'huggingface', 'downloads', 'codex', 'chatgpt')):
            # .bin is ambiguous (Gradle caches etc. are not models).
            # Only treat it as a model if it actually starts like a
            # pickle (protocol byte 0x80) or a zip archive.
            try:
                with open(p, 'rb') as fh:
                    head = fh.read(4)
            except OSError:
                head = b''
            if head[:1] == b'\x80' or head[:2] == b'PK':
                files.append(p)

if not files:
    print('[OK]    No local model files found in home.')
model_dirs = set()
for p in sorted(files)[:200]:
    model_dirs.add(os.path.dirname(p))
    ext = os.path.splitext(p)[1].lower()
    try:
        size = os.path.getsize(p)
    except OSError:
        size = -1
    rel = p.replace(HOME, '~', 1)
    if ext == '.gguf':
        try:
            with open(p, 'rb') as f:
                magic = f.read(4)
        except OSError:
            magic = b''
        if magic == b'GGUF':
            print(f'[OK]    GGUF (data-only format) {rel} ({size} bytes)')
        else:
            print(f'[WARN]  {rel} claims .gguf but magic bytes are {magic!r} — mislabelled file, do not load.')
    elif ext == '.safetensors':
        try:
            with open(p, 'rb') as f:
                (hlen,) = struct.unpack('<Q', f.read(8))
                header = json.loads(f.read(hlen))
            tensors = [k for k in header if k != '__metadata__']
            print(f'[OK]    safetensors (data-only) {rel} ({size} bytes, {len(tensors)} tensors)')
        except Exception as e:
            print(f'[WARN]  {rel} safetensors header invalid ({e.__class__.__name__}) — do not load.')
    elif ext == '.onnx':
        print(f'[INFO]  ONNX graph {rel} ({size} bytes) — no Python execution, but keep the runtime updated (parser bugs exist).')
    else:
        imports, err = scan_pickle(p)
        danger = sorted(i for i in imports
                        if i.split('.')[0].split(' ')[0] in DANGER_ROOTS
                        or i.split('.')[-1].split(' ')[-1] in DANGER_CALLS)
        if danger:
            print(f'[WARN]  PICKLE MODEL WITH DANGEROUS IMPORTS {rel}: {", ".join(danger)} — loading this can run code. Do not load unless you fully trust the source.')
        elif err:
            print(f'[WARN]  Pickle model {rel} could not be fully inspected ({err}). Treat as executable.')
        else:
            shown = ', '.join(sorted(imports)[:6]) or 'none seen'
            print(f'[INFO]  Pickle model {rel} ({size} bytes), imports: {shown}. Pickle can always run code on load — prefer safetensors/GGUF.')
if len(files) > 200:
    print(f'[INFO]  ...and {len(files) - 200} more model files not listed.')

# Code shipped alongside weights = remote-code execution path
for d in sorted(model_dirs):
    try:
        entries = os.listdir(d)
    except OSError:
        continue
    code = [e for e in entries
            if os.path.splitext(e)[1].lower() in ('.py', '.sh', '.so', '.dll', '.exe')]
    if code:
        print(f'[WARN]  Code files beside model weights in {d.replace(HOME, "~", 1)}: {", ".join(sorted(code)[:10])} — review before loading (trust_remote_code runs this).')
    cfg = os.path.join(d, 'config.json')
    if os.path.isfile(cfg):
        try:
            with open(cfg, 'r', errors='ignore') as f:
                text = f.read(262144)
            if 'auto_map' in text or 'trust_remote_code' in text:
                print(f'[WARN]  {cfg.replace(HOME, "~", 1)} references custom code (auto_map/trust_remote_code). Loading may execute repo code.')
        except OSError:
            pass
PYEOF
)"
  echo "$MODEL_SCAN_OUT"
  MODEL_WARNS="$(printf '%s\n' "$MODEL_SCAN_OUT" | grep -c '^\[WARN\]' || true)"
  WARNINGS=$((WARNINGS + MODEL_WARNS))
else
  warn "python3 not found; model-file malware scan skipped."
fi
info "Safe model habits: official publisher only, GGUF/safetensors over pickle, pin a revision/digest (not 'latest'), record sha256 (--hash-models), first load offline."

section "17. Baseline diff — what arrived since you last trusted this machine"
mkdir -p "$BASELINE_DIR"
CURRENT_INV="$(mktemp)"
inventory > "$CURRENT_INV"
if [ "$MAKE_BASELINE" -eq 1 ]; then
  cp "$CURRENT_INV" "$BASELINE_FILE"
  ok "Baseline saved to $BASELINE_FILE ($(wc -l < "$BASELINE_FILE") inventory lines)."
  echo "Future runs will flag anything new against this snapshot."
elif [ -f "$BASELINE_FILE" ]; then
  ADDED="$(comm -13 "$BASELINE_FILE" "$CURRENT_INV" || true)"
  REMOVED="$(comm -23 "$BASELINE_FILE" "$CURRENT_INV" || true)"
  if [ -n "$ADDED" ]; then
    warn "NEW since baseline — if you didn't install these, an update (or something else) did:"
    echo "$ADDED" | sed 's/^/  + /'
  else
    ok "Nothing new since baseline."
  fi
  if [ -n "$REMOVED" ]; then
    info "Removed/changed since baseline:"
    echo "$REMOVED" | sed 's/^/  - /'
  fi
  echo "If every change above is one you approved, refresh the baseline:"
  echo "  $0 --baseline"
else
  warn "No baseline yet. Secret-install detection needs one. Save today's state:"
  echo "  $0 --baseline"
fi
rm -f "$CURRENT_INV"

section "Summary"
echo "Warnings: $WARNINGS    Notes: $NOTES"
echo "Full report: $REPORT"
echo
echo "What this audit CANNOT prove:"
echo " - That no malware exists (only that these checks found no sign)."
echo " - That nothing listened earlier (mic/camera checks are 'right now')."
echo " - Anything about your phone, TV, router, or other devices."
echo " - Firmware/hardware-level implants."
echo " - That an OTA update was benign — only that its changes are"
echo "   listed against your baseline for you to judge."
echo " - That a data-only model (GGUF/safetensors) is honest — its"
echo "   weights can still be poisoned or biased; format safety is"
echo "   about code execution, not truth."
echo
echo "For a stronger picture: re-run with sudo, run the malware tools"
echo "above, watch outbound connections over time (OpenSnitch), and"
echo "check DNS logs at the router/Pi-hole level for every device."

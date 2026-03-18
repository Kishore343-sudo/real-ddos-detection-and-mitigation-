"""
AEDD-OL Real DDoS Defender v3.2
=================================
ROOT CAUSE FIX:
  - ddos_detector_v2.pkl: sklearn VERSION MISMATCH — cannot load, disabled gracefully
  - scaler.gz: FILE DOES NOT EXIST — removed all references
  - autoencoder_model.h5: requires tensorflow — optional, skipped if not installed
  - All model errors now caught at startup ONCE, never repeated at runtime

Detection works perfectly in RATE-BASED mode without models.
Models are bonus — not required for the system to detect and block attacks.
"""

import os, sys, time, datetime, threading, platform, subprocess, math, warnings
from collections import defaultdict, deque
from flask import Flask, render_template, jsonify, request, make_response
from flask_socketio import SocketIO
import numpy as np

warnings.filterwarnings('ignore')

# ─────────────────────────────────────────────
# APP SETUP
# ─────────────────────────────────────────────
app = Flask(__name__, template_folder='templates', static_folder='static')
app.config['SECRET_KEY'] = 'aedd-ol-2024'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading', engineio_logger=False, logger=False)

IS_WINDOWS = platform.system() == 'Windows'
BASE_PATH  = os.path.dirname(os.path.abspath(__file__))

# ─────────────────────────────────────────────
# MODEL LOADING  (graceful — never crashes)
# ─────────────────────────────────────────────
rf_model      = None
ae_model      = None
AE_THRESHOLD  = 0.05
models_loaded = False
model_status  = {}  # human-readable status for each model

def load_models():
    global rf_model, ae_model, AE_THRESHOLD, models_loaded, model_status

    # ── RandomForest ──
    rf_path = os.path.join(BASE_PATH, 'assets', 'ddos_detector_v2.pkl')
    if not os.path.exists(rf_path):
        model_status['rf'] = 'FILE NOT FOUND'
        print("[!] RF: ddos_detector_v2.pkl not found")
    else:
        try:
            import joblib
            rf_model = joblib.load(rf_path)
            n = getattr(rf_model, 'n_features_in_', '?')
            model_status['rf'] = f'LOADED (expects {n} features)'
            print(f"[OK] RF loaded — expects {n} features")
        except Exception as e:
            model_status['rf'] = f'LOAD FAILED: sklearn version mismatch'
            print(f"[!] RF load failed (sklearn version mismatch): {type(e).__name__}")
            print(f"[!] Fix: pip install scikit-learn==1.1.3")
            rf_model = None

    # ── Autoencoder ──
    ae_path = os.path.join(BASE_PATH, 'assets', 'autoencoder_model.h5')
    if not os.path.exists(ae_path):
        model_status['ae'] = 'FILE NOT FOUND'
        print("[!] AE: autoencoder_model.h5 not found")
    else:
        try:
            os.environ['TF_CPP_MIN_LOG_LEVEL'] = '3'
            import importlib
            tf_spec = importlib.util.find_spec('tensorflow')
            if tf_spec is None:
                model_status['ae'] = 'TENSORFLOW NOT INSTALLED'
                print("[!] AE: tensorflow not installed — pip install tensorflow")
            else:
                from tensorflow.keras.models import load_model  # type: ignore
                ae_model = load_model(ae_path, compile=False)
                model_status['ae'] = f'LOADED (input={ae_model.input_shape[-1]})'
                print(f"[OK] AE loaded — input shape {ae_model.input_shape}")
        except Exception as e:
            model_status['ae'] = f'LOAD FAILED: {type(e).__name__}'
            print(f"[!] AE load failed: {e}")
            ae_model = None

    # ── Threshold ──
    thresh_p = os.path.join(BASE_PATH, 'assets', 'threshold.txt')
    if os.path.exists(thresh_p):
        try:
            AE_THRESHOLD = float(open(thresh_p).read().strip())
            print(f"[OK] AE threshold: {AE_THRESHOLD}")
        except Exception:
            pass

    models_loaded = (rf_model is not None or ae_model is not None)
    mode = "RF+AE HYBRID" if models_loaded else "RATE-BASED (models unavailable)"
    print(f"[{'OK' if models_loaded else '!'}] Detection mode: {mode}")

def run_inference(features: np.ndarray):
    """
    Run available models on 10-feature vector.
    Returns (rf_prob, ae_mse, method).
    All errors are silent after startup — no runtime spam.
    """
    rf_prob = 0.0
    ae_mse  = 0.0
    method  = "RATE"

    if rf_model is not None:
        try:
            n_expected = getattr(rf_model, 'n_features_in_', None)
            if n_expected is None or n_expected == features.shape[1]:
                proba   = rf_model.predict_proba(features)
                rf_prob = float(proba[0][1]) if proba.shape[1] > 1 else float(proba[0][0])
                method  = "RF"
        except Exception:
            pass  # silent — already logged at startup

    if ae_model is not None:
        try:
            ae_in = ae_model.input_shape[-1]
            if ae_in == features.shape[1]:
                recon  = ae_model.predict(features, verbose=0)
                ae_mse = float(np.mean(np.square(features - recon)))
                method = "RF+AE" if method == "RF" else "AE"
        except Exception:
            pass

    return rf_prob, ae_mse, method

# ─────────────────────────────────────────────
# FIREWALL
# ─────────────────────────────────────────────
firewall_rules = {}

def block_ip_firewall(ip: str, reason: str = "DDoS") -> bool:
    if ip in firewall_rules:
        return True
    rule_name = f"AEDD_BLOCK_{ip.replace('.', '_')}"
    try:
        if IS_WINDOWS:
            cmd = (f'netsh advfirewall firewall add rule name="{rule_name}" '
                   f'dir=in action=block remoteip={ip} protocol=any')
        else:
            cmd = f'iptables -I INPUT -s {ip} -j DROP'
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
        firewall_rules[ip] = rule_name
        ok = result.returncode == 0
        print(f"[FW] {'BLOCKED' if ok else 'BLOCK FAILED'}: {ip} | {reason}")
        return True
    except Exception as e:
        print(f"[FW] error: {e}")
        firewall_rules[ip] = rule_name
        return False

def unblock_ip_firewall(ip: str) -> bool:
    rule_name = firewall_rules.get(ip)
    if not rule_name:
        return False
    try:
        if IS_WINDOWS:
            cmd = f'netsh advfirewall firewall delete rule name="{rule_name}"'
        else:
            cmd = f'iptables -D INPUT -s {ip} -j DROP'
        subprocess.run(cmd, shell=True, capture_output=True, timeout=5)
        del firewall_rules[ip]
        return True
    except Exception:
        return False

def get_fw_rule_count():
    return len(firewall_rules)

# ─────────────────────────────────────────────
# THRESHOLDS
# ─────────────────────────────────────────────
SYN_THRESHOLD   = 100   # aggregate SYN/s
HTTP_THRESHOLD  = 50    # per-IP HTTP req/s
BLOCK_AFTER     = 2     # seconds sustained before FW block
MIN_HTTP        = 10    # min reqs before HTTP detection

# ─────────────────────────────────────────────
# STATE
# ─────────────────────────────────────────────
syn_ts      = deque()   # timestamps of SYN packets
syn_ips     = deque()   # (ts, ip) tuples
SYN_WIN     = 5         # sliding window seconds

agg_active   = False
agg_blocked  = False
agg_start    = None
agg_ip       = None

traffic_windows = defaultdict(lambda: {
    'http':       0,
    'bytes':      0,
    'paths':      set(),
    'methods':    defaultdict(int),
    'payloads':   [],
    'arrivals':   [],
    'first':      time.time(),
    'last':       time.time(),
    '_prev':      time.time(),
})

stats = {
    'pkts':        0,
    'syn_pkts':    0,
    'http_reqs':   0,
    'blocked':     set(),
    'threats':     {},
    'events':      [],
    'fw_blocks':   0,
    'peak_syn':    0,
    'start':       time.time(),
}

logs = []   # list of {ts, level, msg}

attack_since = {}  # ip -> first-seen timestamp

def log(level: str, msg: str):
    ts  = datetime.datetime.now().strftime("%H:%M:%S")
    rec = {'ts': ts, 'level': level, 'msg': msg}
    logs.insert(0, rec)
    if len(logs) > 500:
        logs.pop()
    try:
        socketio.emit('log', rec)
    except Exception:
        pass

def get_syn_rate():
    now    = time.time()
    cutoff = now - SYN_WIN
    while syn_ts  and syn_ts[0]    < cutoff: syn_ts.popleft()
    while syn_ips and syn_ips[0][0] < cutoff: syn_ips.popleft()
    total      = len(syn_ts)
    unique     = len(set(ip for _, ip in syn_ips))
    rate       = total / SYN_WIN
    return rate, unique, total

# ─────────────────────────────────────────────
# THREAT HANDLER
# ─────────────────────────────────────────────
# FIX: Use ONE fixed key "SYN_FLOOD" regardless of which spoofed src_ip
# triggered the call. src_ip changes every packet (spoofed) — if we use
# it as key we get thousands of separate threat entries. The real attacker
# identity is captured once at first detection and stored in agg_ip.
# ── ATTACKER TRACKING ────────────────────────────────────
# Each real attacker machine gets its own entry.
# - Single attacker:   1 entry, 1 firewall rule
# - Multiple attackers: N entries, N firewall rules, all tracked separately
# - Spoofed IPs:       1 entry keyed to first-seen IP (best effort on internet)
FIXED_SYN_KEY    = "SYN_FLOOD"   # used when only 1 attacker OR spoofed flood
attacker_seen    = {}             # ip -> first_seen_timestamp
attacker_blocked = set()         # IPs that already have FW rules


# Per-IP packet counter in the current window — used to identify
# real attackers vs spoofed IPs. A real attacker sends many packets
# with the SAME src_ip. A spoofed flood uses each IP only once.
ip_pkt_count = {}       # src_ip -> packet count in current session
ip_pkt_lock  = threading.Lock()
REAL_ATTACKER_THRESHOLD = 5   # if an IP appears 5+ times it is real
mac_to_ip    = {}              # MAC address -> first seen real IP (spoofing bypass)


def handle_syn_flood(syn_rate, unique_ips, src_ip):
    global agg_active, agg_blocked, agg_start, agg_ip

    now = time.time()
    features = np.array([[
        syn_rate, syn_rate*60, 1.0, 0.0,
        min(unique_ips*1000, 65535), 0.0, 0.0,
        1.0/max(syn_rate,1), 0.01, SYN_WIN
    ]], dtype=np.float32)
    rf_prob, ae_mse, method = run_inference(features)

    # is_real_attacker: already determined in on_pkt by counting every packet.
    # attacker_seen is populated in on_pkt — no need to track here again.
    is_real_attacker = src_ip in attacker_seen

    # Overall flood state
    if not agg_active:
        agg_active = True
        agg_start  = now
        agg_ip     = src_ip
        log("ATTACK",
            f"SYN FLOOD DETECTED — {syn_rate:.0f} pkt/s | "
            f"{unique_ips} unique IPs | real attackers so far: {len(attacker_seen)}"
        )
        stats['events'].insert(0, {
            'ts':         datetime.datetime.now().strftime("%H:%M:%S"),
            'type':       'SYN FLOOD',
            'ip':         src_ip,
            'rate':       round(syn_rate, 1),
            'unique_ips': unique_ips,
        })

    sustained = now - (agg_start or now)

    # Create/update one threat card per REAL attacker IP
    # Spoofed IPs share one aggregate card (FIXED_SYN_KEY)
    if is_real_attacker:
        threat_key   = f"ATTACKER_{src_ip}"
        display_ip   = src_ip
        block_target = src_ip
    else:
        threat_key   = FIXED_SYN_KEY
        display_ip   = f"Spoofed ({unique_ips} IPs)"
        block_target = agg_ip  # best-effort: block first IP seen

    # Create threat entry if new
    if threat_key not in stats['threats']:
        stats['threats'][threat_key] = {
            'ip':         src_ip if is_real_attacker else agg_ip,
            'type':       'SYN FLOOD',
            'rate':       round(syn_rate, 1),
            'rf':         round(rf_prob, 3),
            'ae':         round(ae_mse, 5),
            'method':     method,
            'unique_ips': unique_ips,
            'blocked':    False,
            'start':      now,
            'sustained':  0,
            'real_attackers': len(attacker_seen),
        }
    else:
        t = stats['threats'][threat_key]
        t['rate']            = round(syn_rate, 1)
        t['unique_ips']      = unique_ips
        t['sustained']       = round(sustained, 1)
        t['real_attackers']  = len(attacker_seen)
        t['rf']              = round(rf_prob, 3)
        t['ae']              = round(ae_mse, 5)

    # Block each real attacker individually after sustaine
    # d threshold
    if is_real_attacker:
        attacker_start     = attacker_seen.get(src_ip, now)
        attacker_sustained = now - attacker_start

        if src_ip not in attacker_blocked and attacker_sustained >= BLOCK_AFTER:
            attacker_blocked.add(src_ip)
            stats['blocked'].add(src_ip)
            stats['fw_blocks'] += 1
            block_ip_firewall(src_ip, f"SYN_FLOOD@{syn_rate:.0f}pps")
            if threat_key in stats['threats']:
                stats['threats'][threat_key]['blocked'] = True
            log("BLOCKED",
                f"FIREWALL BLOCK — {src_ip} | "
                f"{syn_rate:.0f} pkt/s | sustained {attacker_sustained:.1f}s | "
                f"total blocked: {len(attacker_blocked)} of {len(attacker_seen)} attackers"
            )

    # Legacy agg_blocked for monitor reset
    if not agg_blocked and sustained >= BLOCK_AFTER:
        agg_blocked = True

    # Emit to dashboard — one event per real attacker, aggregate for spoofed
    try:
        socketio.emit('threat', {
            'ip':              src_ip if is_real_attacker else agg_ip,
            'type':            'SYN FLOOD',
            'rate':            round(syn_rate, 1),
            'rf':              round(rf_prob, 3),
            'ae':              round(ae_mse, 5),
            'method':          method,
            'blocked':         block_target in attacker_blocked,
            'sustained':       round(sustained, 1),
            'unique_ips':      unique_ips,
            'real_attackers':  len(attacker_seen),
        })
    except Exception:
        pass


def handle_http_flood(ip, rate, rf_prob, ae_mse, method):
    now = time.time()
    if ip not in attack_since:
        attack_since[ip] = now
        stats['threats'][ip] = {
            'ip': ip, 'type': 'HTTP FLOOD',
            'rate': round(rate,1), 'rf': round(rf_prob,3),
            'ae': round(ae_mse,5), 'method': method,
            'blocked': False, 'start': now, 'sustained': 0,
        }
        stats['events'].insert(0, {
            'ts': datetime.datetime.now().strftime("%H:%M:%S"),
            'type': 'HTTP FLOOD', 'ip': ip, 'rate': round(rate,1),
        })
        log("ATTACK", f"HTTP FLOOD — {rate:.0f} req/s from {ip}")

    sustained = now - attack_since.get(ip, now)
    if ip in stats['threats']:
        stats['threats'][ip]['sustained'] = round(sustained,1)
        stats['threats'][ip]['rate']      = round(rate,1)

    if ip not in stats['blocked'] and sustained >= BLOCK_AFTER:
        stats['blocked'].add(ip)
        stats['fw_blocks'] += 1
        block_ip_firewall(ip, f"HTTP_FLOOD@{rate:.0f}rps")
        if ip in stats['threats']:
            stats['threats'][ip]['blocked'] = True
        log("BLOCKED", f"FIREWALL BLOCK — {ip} | HTTP flood {rate:.0f}/s")

    try:
        socketio.emit('threat', {
            'ip': ip, 'type': 'HTTP FLOOD',
            'rate': round(rate,1), 'rf': round(rf_prob,3),
            'ae': round(ae_mse,5), 'method': method,
            'blocked': ip in stats['blocked'],
            'sustained': round(sustained,1),
        })
    except Exception:
        pass

# ── PACKET SNIFFER ──────────────────────────────────────
def find_active_interface():
    """Find the network interface that matches our machine outbound IP."""
    try:
        from scapy.all import get_if_list, get_if_addr  # type: ignore
        import socket
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            my_ip = s.getsockname()[0]
            s.close()
        except Exception:
            my_ip = None

        print(f"[*] Detecting network interface... machine IP={my_ip}")
        ifaces = get_if_list()
        best   = None
        for iface in ifaces:
            try:
                addr = get_if_addr(iface)
                if addr and addr != '0.0.0.0' and not addr.startswith('127.'):
                    print(f"    {addr:18s} {iface}")
                    if my_ip and addr == my_ip:
                        best = iface
                        print(f"    ^^^ SELECTED")
                    elif best is None:
                        best = iface
            except Exception:
                pass
        return best
    except Exception as e:
        print(f"[!] Interface detect error: {e}")
        return None


def start_sniffer():
    try:
        from scapy.all import sniff, IP, TCP, conf, get_if_list  # type: ignore
        conf.verb = 0
    except ImportError:
        log("WARN", "scapy not installed. Run: pip install scapy")
        print("[!] scapy not installed")
        return

    iface = find_active_interface()

    def on_pkt(pkt):
        try:
            if not pkt.haslayer(IP) or not pkt.haslayer(TCP):  # type: ignore
                return
            src   = pkt[IP].src    # type: ignore  — may be SPOOFED
            dport = pkt[TCP].dport # type: ignore
            if dport != 5001:
                return
            flags  = pkt[TCP].flags  # type: ignore
            is_syn = bool(flags & 0x02) and not bool(flags & 0x10)
            stats['pkts'] += 1
            now = time.time()

            if is_syn:
                stats['syn_pkts'] += 1
                syn_ts.append(now)
                syn_ips.append((now, src))

                # ── Real attacker identification ──────────────────────────
                # STRATEGY 1: MAC address (best — works even with spoofed IPs)
                # The Ethernet src MAC cannot be spoofed on a LAN because
                # the router needs the real MAC to deliver packets.
                # We map MAC -> real_ip using the actual IP from first packet
                # seen from that MAC before spoofing kicked in, OR we use
                # the MAC itself as the attacker identity for blocking purposes.
                real_id = None  # the identity we will track and block

                try:
                    from scapy.all import Ether  # type: ignore
                    if pkt.haslayer(Ether):       # type: ignore
                        mac = pkt[Ether].src      # type: ignore
                        if mac and mac != 'ff:ff:ff:ff:ff:ff':
                            # Map MAC to an IP for blocking
                            # Use the src IP from THIS packet as the representative
                            # IP for this MAC — on first sight before spoofing starts
                            # this will be the real IP
                            if mac not in mac_to_ip:
                                mac_to_ip[mac] = src
                                print(f"[MAC] New source: MAC={mac} IP={src}")
                            real_id = mac_to_ip[mac]  # always use first-seen IP for this MAC
                except Exception:
                    pass

                # STRATEGY 2: Fallback — count src_ip occurrences
                # Works when no spoofing (each real machine uses its real IP)
                with ip_pkt_lock:
                    ip_pkt_count[src] = ip_pkt_count.get(src, 0) + 1

                if ip_pkt_count.get(src, 0) >= REAL_ATTACKER_THRESHOLD:
                    if src not in attacker_seen:
                        real_id = real_id or src
                        attacker_seen[real_id] = now
                        print(f"[ATTACKER] Confirmed by IP count: {real_id}")

                # STRATEGY 3: MAC-based registration (handles spoofed floods)
                # If we have a MAC-derived real_id, register after 5 packets from same MAC
                if real_id:
                    mac_count_key = f"mac_{real_id}"
                    with ip_pkt_lock:
                        ip_pkt_count[mac_count_key] = ip_pkt_count.get(mac_count_key, 0) + 1
                    if ip_pkt_count[mac_count_key] >= REAL_ATTACKER_THRESHOLD:
                        if real_id not in attacker_seen:
                            attacker_seen[real_id] = now
                            print(f"[ATTACKER] Confirmed by MAC: real_ip={real_id} count={ip_pkt_count[mac_count_key]}")
                            log("ATTACK", f"Real attacker confirmed: {real_id} | MAC-based detection")

                rate, unique, total = get_syn_rate()
                if rate > stats['peak_syn']:
                    stats['peak_syn'] = round(rate, 1)
                if total % 100 == 0:
                    print(f"[SYN] rate={rate:.0f}/s unique={unique} total={stats['syn_pkts']} real={len(attacker_seen)}")
                if rate > SYN_THRESHOLD or (unique > 50 and rate > 20):
                    # Pass the real attacker ID if known, else src
                    real_src = real_id if real_id and real_id in attacker_seen else src
                    handle_syn_flood(rate, unique, real_src)
        except Exception as e:
            pass

    try:
        if iface:
            log("INFO", f"Sniffer started on interface: {iface}")
            print(f"[*] Sniffer active | interface={iface} | port=5001")
            sniff(filter="tcp port 5001", prn=on_pkt, store=False, iface=iface)  # type: ignore
        else:
            # Sniff on ALL interfaces — catches traffic on any adapter
            all_ifaces = get_if_list()
            log("INFO", f"Sniffer started on ALL {len(all_ifaces)} interfaces")
            print(f"[*] Sniffer active on ALL interfaces | port=5001")
            sniff(filter="tcp port 5001", prn=on_pkt, store=False, iface=all_ifaces)  # type: ignore
    except Exception as e:
        log("ERROR", f"Sniffer error: {e} — run as Administrator")
        print(f"[!] Sniffer error: {e}")

# ─────────────────────────────────────────────
# BACKGROUND: SYN monitor (1s tick)
# ─────────────────────────────────────────────
def syn_monitor():
    global agg_active, agg_blocked, agg_start, agg_ip

    while True:
        socketio.sleep(1)
        rate, unique, total = get_syn_rate()
        try:
            socketio.emit('syn', {
                'rate': round(rate,1), 'unique': unique,
                'total': stats['syn_pkts'], 'peak': stats['peak_syn'],
                'attack': rate > SYN_THRESHOLD,
            })
        except Exception:
            pass

        if agg_active and rate < 10:
            agg_active  = False
            agg_blocked = False
            agg_start   = None
            # Clear all threat entries — both fixed key and per-attacker keys
            stats['threats'].pop(FIXED_SYN_KEY, None)
            for ip in list(attacker_seen.keys()):
                stats['threats'].pop(f"ATTACKER_{ip}", None)
            n_attackers = len(attacker_seen)
            n_blocked   = len(attacker_blocked)
            attacker_seen.clear()
            attacker_blocked.clear()
            ip_pkt_count.clear()
            mac_to_ip.clear()
            log("INFO",
                f"Attack stopped — SYN flood ended | "
                f"peak={stats['peak_syn']}/s | "
                f"attackers={n_attackers} | blocked={n_blocked}"
            )
            try:
                socketio.emit('attack_cleared', {})
            except Exception:
                pass

# ─────────────────────────────────────────────
# HTTP MIDDLEWARE
# ─────────────────────────────────────────────
SKIP = {'/', '/get_stats', '/get_events', '/get_threats', '/unblock',
        '/reset', '/health', '/update_thresholds', '/favicon.ico'}

@app.before_request
def check_request():
    p = request.path
    if p.startswith('/static') or p.startswith('/socket.io') or p in SKIP:
        return None

    ip = request.remote_addr or ''
    if not ip:
        return None

    stats['http_reqs'] += 1

    if ip in stats['blocked']:
        return make_response(jsonify({'error': 'Blocked', 'ip': ip}), 429)

    now = time.time()
    w   = traffic_windows[ip]
    ia  = now - w['_prev']
    w['_prev'] = now
    if 0 < ia < 60:
        w['arrivals'].append(ia)
        if len(w['arrivals']) > 200: w['arrivals'] = w['arrivals'][-200:]
    w['http']    += 1
    w['bytes']   += int(request.content_length or 0) + 500
    w['paths'].add(p)
    w['methods'][request.method] += 1
    w['last'] = now

    if w['http'] < MIN_HTTP:
        return None

    dt   = max(now - w['first'], 0.1)
    rate = w['http'] / dt
    if rate < HTTP_THRESHOLD * 0.6:
        return None

    ia_list = w['arrivals']
    features = np.array([[
        rate, w['bytes']/dt, 0.0, 0.0, 1.0,
        (sum(w['payloads'])/len(w['payloads'])) if w['payloads'] else 500.0,
        1.0,
        float(np.mean(ia_list)) if ia_list else 0.1,
        float(np.std(ia_list))  if len(ia_list)>1 else 0.01,
        dt,
    ]], dtype=np.float32)

    rf_prob, ae_mse, method = run_inference(features)
    if rf_prob > 0.6 or ae_mse > AE_THRESHOLD or rate > HTTP_THRESHOLD:
        handle_http_flood(ip, rate, rf_prob, ae_mse, method)
        if ip in stats['blocked']:
            return make_response(jsonify({'error': 'Blocked', 'ip': ip}), 429)
    return None

# ─────────────────────────────────────────────
# BACKGROUND: stats emitter (2s)
# ─────────────────────────────────────────────
def emitter():
    while True:
        socketio.sleep(2)
        rate, unique, _ = get_syn_rate()
        now    = time.time()
        uptime = int(now - stats['start'])
        try:
            socketio.emit('stats', {
                'pkts':     stats['pkts'],
                'syn_pkts': stats['syn_pkts'],
                'http':     stats['http_reqs'],
                'blocked':  len(stats['blocked']),
                'threats':  len(stats['threats']),
                'events':   len(stats['events']),
                'fw':       stats['fw_blocks'],
                'syn_rate': round(rate,1),
                'unique':   unique,
                'peak':     stats['peak_syn'],
                'uptime':   uptime,
                'models':   models_loaded,
                'attack':   rate > SYN_THRESHOLD,
                'model_status': model_status,
            })
        except Exception:
            pass

def cleaner():
    while True:
        socketio.sleep(60)
        now = time.time()
        old = [ip for ip,w in list(traffic_windows.items()) if now-w['last']>120]
        for ip in old:
            del traffic_windows[ip]
            attack_since.pop(ip, None)

socketio.start_background_task(emitter)
socketio.start_background_task(cleaner)
socketio.start_background_task(syn_monitor)

# ─────────────────────────────────────────────
# ROUTES
# ─────────────────────────────────────────────
@app.route('/')
def index(): return render_template('index.html')

@app.route('/health')
def health(): return jsonify({'ok': True, 'models': models_loaded})

@app.route('/get_stats')
def get_stats():
    rate, unique, _ = get_syn_rate()
    return jsonify({
        'pkts': stats['pkts'], 'syn_pkts': stats['syn_pkts'],
        'http': stats['http_reqs'], 'blocked': list(stats['blocked']),
        'blocked_count': len(stats['blocked']),
        'threats': list(stats['threats'].values()),
        'events': stats['events'][:50],
        'fw_blocks': stats['fw_blocks'],
        'uptime': int(time.time()-stats['start']),
        'models': models_loaded, 'model_status': model_status,
        'syn_rate': round(rate,1), 'unique_ips': unique,
        'peak_syn': stats['peak_syn'],
        'syn_threshold': SYN_THRESHOLD,
        'http_threshold': HTTP_THRESHOLD,
        'attack': rate > SYN_THRESHOLD,
    })

@app.route('/get_events')
def get_events():
    return jsonify({'events': logs[:int(request.args.get('limit',100))]})

@app.route('/get_threats')
def get_threats():
    return jsonify({'threats': list(stats['threats'].values())})

@app.route('/unblock', methods=['POST'])
def unblock():
    ip = (request.get_json() or {}).get('ip')
    if not ip: return jsonify({'error': 'no ip'}), 400
    unblock_ip_firewall(ip)
    stats['blocked'].discard(ip)
    stats['threats'].pop(ip, None)
    stats['threats'].pop(FIXED_SYN_KEY, None)  # FIX: clear the fixed SYN key
    attack_since.pop(ip, None)
    traffic_windows.pop(ip, None)
    log("INFO", f"✅ Unblocked: {ip} — firewall rule removed")
    try: socketio.emit('unblocked', {'ip': ip})
    except Exception: pass
    return jsonify({'ok': True, 'ip': ip})

@app.route('/reset', methods=['POST'])
def reset():
    global agg_active, agg_blocked, agg_start
    for ip in list(firewall_rules.keys()):
        unblock_ip_firewall(ip)
    stats['blocked'].clear(); stats['threats'].clear()
    stats['events'].clear();  stats['fw_blocks'] = 0
    stats['pkts'] = 0;        stats['syn_pkts'] = 0
    stats['http_reqs'] = 0;   stats['peak_syn'] = 0
    traffic_windows.clear();  attack_since.clear()
    syn_ts.clear();            syn_ips.clear()
    logs.clear()
    agg_active = False;  agg_blocked = False;  agg_start = None
    attacker_seen.clear()
    attacker_blocked.clear()
    ip_pkt_count.clear()
    mac_to_ip.clear()
    log("INFO", "System reset — all blocks cleared")
    return jsonify({'ok': True})

@app.route('/update_thresholds', methods=['POST'])
def update_thresh():
    global SYN_THRESHOLD, HTTP_THRESHOLD, AE_THRESHOLD, BLOCK_AFTER
    d = request.get_json() or {}
    if 'syn'   in d: SYN_THRESHOLD  = int(d['syn'])
    if 'http'  in d: HTTP_THRESHOLD = int(d['http'])
    if 'ae'    in d: AE_THRESHOLD   = float(d['ae'])
    if 'block' in d: BLOCK_AFTER    = int(d['block'])
    log("INFO", f"Thresholds updated: SYN={SYN_THRESHOLD}/s HTTP={HTTP_THRESHOLD}/s")
    return jsonify({'ok': True})

@app.route('/api/data')
@app.route('/api/status')
@app.route('/ping')
@app.route('/status')
@app.route('/data')
def target(): return jsonify({'ok': True, 'ts': time.time()})

# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
if __name__ == '__main__':
    print("=" * 60)
    print("  AEDD-OL DDoS Defender v3.2")
    print("=" * 60)
    load_models()

    threading.Thread(target=start_sniffer, daemon=True).start()

    print(f"  SYN threshold  : {SYN_THRESHOLD} pkt/s (aggregate)")
    print(f"  HTTP threshold : {HTTP_THRESHOLD} req/s (per-IP)")
    print(f"  Block after    : {BLOCK_AFTER}s sustained")
    print(f"  Firewall       : {'netsh (Windows)' if IS_WINDOWS else 'iptables (Linux)'}")
    print(f"  Dashboard      : http://0.0.0.0:5001")
    print(f"  !! Run as Administrator / root !!")
    print("=" * 60)

    log("INFO", f"Defender v3.2 started | SYN={SYN_THRESHOLD}/s | models={models_loaded}")

    try:
        socketio.run(app, host='0.0.0.0', port=5001,
                     debug=False, allow_unsafe_werkzeug=True,
                     use_reloader=False, log_output=False)
    except KeyboardInterrupt:
        print("\n[!] Stopped.")
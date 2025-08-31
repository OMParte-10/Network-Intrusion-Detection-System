from scapy.all import IP, TCP, UDP, Raw, rdpcap
import pandas as pd
import numpy as np
from .utils import ts_ns

def packet_to_record(pkt):
    try:
        if not pkt.haslayer(IP):
            return None
        ip = pkt[IP]
        proto = "TCP" if pkt.haslayer(TCP) else "UDP" if pkt.haslayer(UDP) else str(ip.proto)
        sport = int(pkt[TCP].sport) if pkt.haslayer(TCP) else int(pkt[UDP].sport) if pkt.haslayer(UDP) else None
        dport = int(pkt[TCP].dport) if pkt.haslayer(TCP) else int(pkt[UDP].dport) if pkt.haslayer(UDP) else None
        payload_len = int(len(pkt[Raw].load)) if pkt.haslayer(Raw) else 0
        flags = int(pkt[TCP].flags) if pkt.haslayer(TCP) else 0
        return {
            "ts": float(pkt.time),
            "src": ip.src,
            "dst": ip.dst,
            "proto": proto,
            "sport": sport,
            "dport": dport,
            "len": int(len(pkt)),
            "payload_len": payload_len,
            "tcp_flags": flags,
        }
    except Exception:
        return None

def build_feature_vector(records):
    # Basic, stateless features. Extend as desired.
    X = []
    for r in records:
        X.append([
            1.0 if r["proto"] == "TCP" else 0.0,
            1.0 if r["proto"] == "UDP" else 0.0,
            float(r["len"]),
            float(r["payload_len"]),
            float(r["tcp_flags"]),
            float(r["dport"] or 0),
            float(r["sport"] or 0),
        ])
    return np.array(X, dtype=float)

def pcap_to_features(pcap_path, out_csv, logger):
    pkts = rdpcap(pcap_path)
    recs = [packet_to_record(p) for p in pkts]
    recs = [r for r in recs if r]
    X = build_feature_vector(recs)
    df = pd.DataFrame(X, columns=[
        "is_tcp","is_udp","len","payload_len","tcp_flags","dport","sport"
    ])
    df.to_csv(out_csv, index=False)
    logger.info(f"Wrote features to {out_csv} with shape {df.shape}")

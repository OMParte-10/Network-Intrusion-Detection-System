import argparse
from .capture import sniff_live, analyze_pcap
from .rules import load_rules
from .model import train_isolation_forest, load_model
from .features import pcap_to_features
from .alerting import AlertSink
from .utils import setup_logging

def main():
    parser = argparse.ArgumentParser(prog="nidspy", description="Network IDS (educational)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # sniff
    p_sniff = sub.add_parser("sniff", help="Live capture and detect")
    p_sniff.add_argument("--iface", required=True, help="Interface to sniff (e.g., eth0)")
    p_sniff.add_argument("--bpf", default=None, help="BPF filter (e.g., 'tcp and port 80')")
    p_sniff.add_argument("--rules", required=False, help="YAML rules file")
    p_sniff.add_argument("--model", required=False, help="Path to joblib model")
    p_sniff.add_argument("--jsonl", required=False, help="Write alerts to JSONL path")
    p_sniff.add_argument("--log", required=False, help="Write logs to file")

    # analyze
    p_an = sub.add_parser("analyze", help="Analyze PCAP offline")
    p_an.add_argument("--pcap", required=True, help="Path to pcap/pcapng")
    p_an.add_argument("--rules", required=False, help="YAML rules file")
    p_an.add_argument("--model", required=False, help="Path to joblib model")
    p_an.add_argument("--jsonl", required=False, help="Write alerts to JSONL path")
    p_an.add_argument("--log", required=False, help="Write logs to file")

    # featurize
    p_feat = sub.add_parser("featurize", help="Extract flow features from PCAP into CSV")
    p_feat.add_argument("--pcap", required=True)
    p_feat.add_argument("--out", required=True)

    # train
    p_train = sub.add_parser("train", help="Train IsolationForest on features CSV")
    p_train.add_argument("--data", required=True)
    p_train.add_argument("--model", required=True)

    args = parser.parse_args()
    logger = setup_logging(args.__dict__.get("log"))

    rules = load_rules(args.__dict__.get("rules")) if args.cmd in ("sniff", "analyze") else None
    model = load_model(args.__dict__.get("model")) if args.__dict__.get("model") else None
    sink = AlertSink(jsonl_path=args.__dict__.get("jsonl"))

    if args.cmd == "sniff":
        sniff_live(iface=args.iface, bpf=args.bpf, rules=rules, model=model, sink=sink, logger=logger)
    elif args.cmd == "analyze":
        analyze_pcap(pcap_path=args.pcap, rules=rules, model=model, sink=sink, logger=logger)
    elif args.cmd == "featurize":
        pcap_to_features(pcap_path=args.pcap, out_csv=args.out, logger=logger)
    elif args.cmd == "train":
        train_isolation_forest(csv_path=args.data, out_model=args.model, logger=logger)

# nidspy — Network Intrusion Detection System (Python)

A lightweight, educational Network Intrusion Detection System that supports both
**signature-based** and **anomaly-based** detection. It can live-capture packets,
analyze offline PCAPs, and raise alerts to console, JSONL, or file.

> ⚠️ Educational project. Do not rely on this in production without security review.

## Features
- Live packet capture with [Scapy]
- Offline analysis from `.pcap` / `.pcapng` files
- Signature rules via simple YAML (think *tiny-Snort*)
- Anomaly detection using `IsolationForest` on basic flow features
- Rich CLI, colored output, JSONL logging
- Extensible modules: `rules`, `features`, `model`, `alerting`

## Quickstart
```bash
# 1) Clone & enter
git clone https://github.com/yourname/nidspy.git
cd nidspy

# 2) Create virtual env (recommended)
python -m venv .venv && . .venv/bin/activate  # Windows: .venv\Scripts\activate

# 3) Install deps
pip install -r requirements.txt

# 4) Run with sample rules (offline)
python -m nidspy analyze --pcap samples/sample.pcap --rules rules/sample_rules.yaml

# 5) Live sniff (requires root/admin for raw sockets)
sudo python -m nidspy sniff --iface eth0 --rules rules/sample_rules.yaml
```

## Training the anomaly model
```bash
# Build a CSV of features from a pcap
python -m nidspy featurize --pcap samples/sample.pcap --out data/flows.csv

# Train IsolationForest on that CSV (unsupervised)
python -m nidspy train --data data/flows.csv --model models/isoforest.joblib
```

## CLI usage
```
python -m nidspy --help
python -m nidspy sniff --iface eth0 [--bpf 'tcp'] --rules rules/sample_rules.yaml
python -m nidspy analyze --pcap traffic.pcap --rules rules/sample_rules.yaml
python -m nidspy featurize --pcap traffic.pcap --out data/flows.csv
python -m nidspy train --data data/flows.csv --model models/isoforest.joblib
```

## Project layout
```
nidspy/
  nidspy/
    __init__.py
    __main__.py
    cli.py
    capture.py
    features.py
    model.py
    rules.py
    alerting.py
    utils.py
  rules/
    sample_rules.yaml
  samples/
    sample.pcap   (placeholder)
  models/         (saved models go here)
  data/           (feature CSVs go here)
  tests/
    test_rules.py
    test_utils.py
```

## Configuration & Rules
See `rules/sample_rules.yaml` for examples (bad ports, IPs, payload keywords, thresholds).

## Notes
- Live sniffing uses Scapy; you may need admin privileges.
- Pcap parsing uses `scapy.rdpcap` (limited for very large captures).
- IsolationForest is unsupervised; treat alerts as hints.

## License
MIT

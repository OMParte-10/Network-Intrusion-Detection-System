from scapy.all import sniff, rdpcap, Packet
from .features import packet_to_record, build_feature_vector
from .rules import evaluate_rules
from .alerting import make_alert
from rich.progress import Progress

def _process_packet(pkt, rules, model, sink, logger):
    try:
        rec = packet_to_record(pkt)
        if rec is None:
            return

        # Signature detection
        sig_hits = evaluate_rules(rec, rules) if rules else []
        for hit in sig_hits:
            sink.emit(make_alert("signature", hit, rec))

        # Anomaly detection
        if model:
            fv = build_feature_vector([rec])
            pred = model.decision_function(fv)[0]  # lower = more anomalous
            if pred < -0.2:  # simple threshold
                sink.emit(make_alert("anomaly", {"score": float(pred)}, rec))
    except Exception as e:
        logger.exception(e)

def sniff_live(iface, bpf, rules, model, sink, logger):
    logger.info(f"Starting live sniff on {iface} (bpf={bpf})")
    sniff(iface=iface, filter=bpf, prn=lambda p: _process_packet(p, rules, model, sink, logger), store=False)

def analyze_pcap(pcap_path, rules, model, sink, logger):
    pkts = rdpcap(pcap_path)
    with Progress() as prog:
        task = prog.add_task("Analyzing PCAP...", total=len(pkts))
        for pkt in pkts:
            _process_packet(pkt, rules, model, sink, logger)
            prog.update(task, advance=1)

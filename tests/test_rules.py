from nidspy.rules import evaluate_rules

def test_bad_port_rule():
    rec = {"dport": 23, "sport": None, "src":"1.1.1.1","dst":"2.2.2.2","proto":"TCP","len":60,"payload_len":0,"tcp_flags":2,"ts":0.0}
    rules = {"bad_ports":[23]}
    hits = evaluate_rules(rec, rules)
    assert any(h["rule"] == "bad_port" for h in hits)

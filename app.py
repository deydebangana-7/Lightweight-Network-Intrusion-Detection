import time, random
import joblib, pandas as pd, streamlit as st
from common import load_raw, encode
from rules import apply_rules

st.set_page_config(page_title="NetGuard", layout="wide")
st.title("🛡️ NetGuard: Live Network Intrusion Detector")

SEV = {"DoS": "High", "U2R": "High", "R2L": "Medium", "Probe": "Medium", "Other": "Low"}
ICON = {"High": "🔴", "Medium": "🟠", "Low": "🟡"}
ACTION = {
    "DoS": "Rate-limit source, check firewall rules",
    "Probe": "Monitor source, block if it continues",
    "R2L": "Review login logs, enforce strong passwords/MFA",
    "U2R": "Isolate host, check for privilege escalation",
    "Brute-force login": "Lock account, enable lockout policy",
    "Traffic flood (DoS)": "Rate-limit source, check firewall rules",
    "Port scan": "Monitor source, block if it continues",
}
ORDER = {"High": 3, "Medium": 2, "Low": 1}

@st.cache_resource
def load_everything():
    bundle = joblib.load("model.joblib")
    raw = load_raw("data/KDDTest+.txt").sample(1000, random_state=7).reset_index(drop=True)
    X = encode(raw, bundle["cols"])
    raw["pred"] = bundle["model"].predict(X)
    raw["conf"] = bundle["model"].predict_proba(X).max(axis=1)
    raw["src_ip"] = [f"192.168.1.{random.randint(2, 254)}" for _ in range(len(raw))]  # simulated
    return raw

data = load_everything()

# --- state ---
ss = st.session_state
ss.setdefault("running", False); ss.setdefault("i", 0)
ss.setdefault("alerts", []); ss.setdefault("seen", 0)

# --- controls ---
speed = st.sidebar.slider("Speed (events/sec)", 1, 20, 5)
if st.sidebar.button("▶ Start"): ss.running = True
if st.sidebar.button("⏸ Stop"): ss.running = False
if st.sidebar.button("🔄 Reset"):
    ss.running = False; ss.i = 0; ss.alerts = []; ss.seen = 0
st.sidebar.caption("Source IPs are simulated because NSL-KDD has no IP addresses.")

def make_alert(row):
    hits = apply_rules(row)
    ml_flag = row["pred"] != "Normal"
    if not ml_flag and not hits:
        return None
    sev, atype, reasons, source = "Low", "", [], []
    if ml_flag:
        sev, atype = SEV.get(row["pred"], "Low"), row["pred"]
        reasons.append(f"ML: {row['pred']} ({row['conf']:.0%} confidence)")
        source.append("ML")
    for t, s, why in hits:
        if ORDER[s] > ORDER[sev]: sev = s
        atype = atype or t
        reasons.append(f"Rule: {why}"); source.append("Rule")
    return {"Time": time.strftime("%H:%M:%S"), "Severity": f"{ICON[sev]} {sev}",
            "Type": atype, "Src IP": row["src_ip"],
            "Service": f"{row['protocol_type']}/{row['service']}",
            "Detected by": "+".join(dict.fromkeys(source)),
            "Why": " | ".join(reasons), "Action": ACTION.get(atype, "Investigate")}

view = st.empty()

def render():
    with view.container():
        a = pd.DataFrame(ss.alerts)
        c1, c2, c3 = st.columns(3)
        c1.metric("Events analysed", ss.seen)
        c2.metric("Alerts raised", len(a))
        c3.metric("High severity", int(a["Severity"].str.contains("High").sum()) if len(a) else 0)
        if len(a):
            left, right = st.columns([2, 1])
            left.subheader("Live alerts"); left.dataframe(a.head(15), use_container_width=True)
            right.subheader("Attack types"); right.bar_chart(a["Type"].value_counts())
            st.subheader("Top suspicious sources"); st.bar_chart(a["Src IP"].value_counts().head(5))
        else:
            st.info("No alerts yet. Press Start.")

render()
while ss.running and ss.i < len(data):
    row = data.iloc[ss.i]; ss.i += 1; ss.seen += 1
    alert = make_alert(row)
    if alert: ss.alerts.insert(0, alert)
    render()
    time.sleep(1 / speed)
if ss.i >= len(data): st.success("Replay finished.")

def apply_rules(row):
    """Return a list of (attack_type, severity, reason) for known patterns."""
    hits = []
    if row["num_failed_logins"] >= 3:
        hits.append(("Brute-force login", "High",
                     f"{int(row['num_failed_logins'])} failed logins in one connection"))
    if row["count"] >= 300 and row["serror_rate"] > 0.8:
        hits.append(("Traffic flood (DoS)", "High",
                     f"{int(row['count'])} connections to one host in 2s, {row['serror_rate']:.0%} SYN errors"))
    if row["diff_srv_rate"] > 0.5 and row["count"] >= 10:
        hits.append(("Port scan", "Medium",
                     f"{row['diff_srv_rate']:.0%} of connections hit different services"))
    return hits

def explain_prediction(G, pred):
    reasons = []

    sensitive = sum(
        1 for _, a in G.nodes(data=True)
        if a.get("is_sensitive", 0) == 1
    )

    sink = sum(
        1 for _, a in G.nodes(data=True)
        if a.get("is_sink", 0) == 1
    )

    density = G.number_of_edges() / max(G.number_of_nodes(), 1)

    if sensitive >= 3:
        reasons.append(
            f"Uses {sensitive} sensitive APIs (location, SMS, device information)."
        )

    if sink >= 2:
        reasons.append(
            f"Contains {sink} sink APIs related to network or file operations."
        )

    if sensitive > 0 and sink > 0:
        reasons.append(
            "Sensitive APIs are connected to sink APIs indicating possible data leakage."
        )

    if density > 0.15:
        reasons.append(
            "Dense API call graph suggests complex or obfuscated behaviour."
        )

    if not reasons:
        reasons.append(
            "No strong malicious behavioural patterns detected."
        )

    return reasons

import networkx as nx


def compute_anomaly_score(G):
    """
    Lightweight VGAE-inspired anomaly score
    (No heavy training – safe for demo & low RAM systems)
    """

    if G.number_of_nodes() == 0:
        return 0.0

    # Graph density
    density = nx.density(G)

    # Average degree
    degrees = [d for _, d in G.degree()]
    avg_degree = sum(degrees) / len(degrees)

    # Sensitive → Sink edge count
    suspicious_edges = 0
    for u, v in G.edges():
        if (
            G.nodes[u].get("is_sensitive", 0) == 1
            and G.nodes[v].get("is_sink", 0) == 1
        ):
            suspicious_edges += 1

    # Normalize scores
    density_score = min(density * 5, 1.0)
    degree_score = min(avg_degree / 10, 1.0)
    suspicious_score = min(suspicious_edges / 10, 1.0)

    # Final anomaly score
    anomaly_score = (
        0.4 * density_score
        + 0.3 * degree_score
        + 0.3 * suspicious_score
    )

    return round(anomaly_score, 2)

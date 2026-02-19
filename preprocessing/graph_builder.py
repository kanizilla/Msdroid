import pandas as pd
import networkx as nx
import pickle

def build_graphs(df):
    """
    Convert dataset into API behaviour graphs.
    Each graph_id becomes one graph.
    """

    graphs = {}
    labels = {}

    print("[*] Building graphs from dataset...")

    for graph_id, group in df.groupby("graph_id"):
        G = nx.Graph()

        apis = group["api"].values

        # Add nodes with features
        for _, row in group.iterrows():
            G.add_node(
                row["api"],
                is_sensitive=row["is_sensitive"],
                is_sink=row["is_sink"]
            )

        # Add edges (API co-occurrence)
        for i in range(len(apis)):
            for j in range(i + 1, len(apis)):
                G.add_edge(apis[i], apis[j])

        graphs[graph_id] = G
        labels[graph_id] = group["label"].iloc[0]

    print(f"[*] Total graphs built: {len(graphs)}")
    return graphs, labels


if __name__ == "__main__":
    from api_mapping import map_api_features
    from load_dataset import load_datasets

    data = load_datasets(
        "../data/drebin.csv",
        "../data/benign.csv"
    )

    data = map_api_features(data)

    graphs, labels = build_graphs(data)

    # Save graphs
    with open("../data/graphs.pkl", "wb") as f:
        pickle.dump((graphs, labels), f)

    print("[*] Graphs saved to data/graphs.pkl")

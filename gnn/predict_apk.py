import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import torch
import networkx as nx
from torch_geometric.utils import from_networkx

from gnn.model import MsDroidGNN


def build_dummy_graph():
    """
    Demo graph builder.
    (Later can be replaced with real APK → API extraction)
    """
    G = nx.Graph()

    # Example APIs
    apis = [
        ("getDeviceId", 1, 0),
        ("HttpURLConnection", 0, 1),
        ("sendTextMessage", 1, 1),
        ("MediaPlayer.start", 0, 0)
    ]

    for api, sens, sink in apis:
        G.add_node(api, is_sensitive=sens, is_sink=sink)

    for i in range(len(apis)):
        for j in range(i + 1, len(apis)):
            G.add_edge(apis[i][0], apis[j][0])

    data = from_networkx(G)

    x = []
    for node in G.nodes(data=True):
        x.append([node[1]["is_sensitive"], node[1]["is_sink"]])

    data.x = torch.tensor(x, dtype=torch.float)
    data.batch = torch.zeros(data.x.size(0), dtype=torch.long)

    return data


def predict():
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    model = MsDroidGNN().to(device)
    model.load_state_dict(torch.load("../models/msdroid_gnn.pth", map_location=device))
    model.eval()

    data = build_dummy_graph().to(device)

    with torch.no_grad():
        out = model(data)
        pred = out.argmax(dim=1).item()

    result = "MALWARE 🚨" if pred == 1 else "BENIGN ✅"
    print("\n🔍 APK Prediction Result:", result)


if __name__ == "__main__":
    predict()

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import torch
from torch_geometric.utils import from_networkx

from apk_analysis.extract_api import extract_api_from_apk
from apk_analysis.apk_to_graph import apk_to_graph
from gnn.model import MsDroidGNN


def predict_apk(apk_path):
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

    # Step 1: Extract APIs
    api_list, call_graph = extract_api_from_apk(apk_path)


    if len(api_list) == 0:
        print("⚠️ No APIs extracted")
        return

    # Step 2: Build graph
    G = apk_to_graph(api_list, call_graph)


    data = from_networkx(G)

    x = []
    for node in G.nodes(data=True):
        x.append([
            node[1].get("is_sensitive", 0),
            node[1].get("is_sink", 0)
        ])

    data.x = torch.tensor(x, dtype=torch.float)
    data.batch = torch.zeros(data.x.size(0), dtype=torch.long)

    # Step 3: Load model
    model = MsDroidGNN().to(device)
    model.load_state_dict(
        torch.load("../models/msdroid_gnn.pth", map_location=device)
    )
    model.eval()

    # Step 4: Predict
    with torch.no_grad():
        out = model(data.to(device))
        pred = out.argmax(dim=1).item()

    result = "🚨 MALWARE" if pred == 1 else "✅ BENIGN"
    print("\n🔍 FINAL APK RESULT:", result)


if __name__ == "__main__":
    apk_path = "../input_apk/PocketFantasy.apk"   # change this
    predict_apk(apk_path)

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import torch
from torch_geometric.loader import DataLoader
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, confusion_matrix

from gnn.dataset import MsDroidDataset
from gnn.model import MsDroidGNN


def evaluate():
    print("[*] Loading dataset...")
    dataset = MsDroidDataset("../data/graphs.pkl").get()

    _, test_data = train_test_split(
        dataset, test_size=0.2, random_state=42
    )

    test_loader = DataLoader(test_data, batch_size=32)

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print("[*] Using device:", device)

    model = MsDroidGNN().to(device)
    model.load_state_dict(torch.load("../models/msdroid_gnn.pth", map_location=device))
    model.eval()

    y_true = []
    y_pred = []

    with torch.no_grad():
        for batch in test_loader:
            batch = batch.to(device)
            out = model(batch)
            preds = out.argmax(dim=1)

            y_true.extend(batch.y.cpu().numpy())
            y_pred.extend(preds.cpu().numpy())

    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred)
    rec = recall_score(y_true, y_pred)
    cm = confusion_matrix(y_true, y_pred)

    print("\n📊 Evaluation Results")
    print("--------------------")
    print(f"Accuracy : {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall   : {rec:.4f}")
    print("\nConfusion Matrix:")
    print(cm)


if __name__ == "__main__":
    evaluate()

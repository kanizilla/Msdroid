import sys
import os

# IMPORTANT: add project root to path FIRST
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import torch
from torch_geometric.loader import DataLoader
from sklearn.model_selection import train_test_split

from gnn.dataset import MsDroidDataset
from gnn.model import MsDroidGNN


def train():
    print("[*] Loading dataset...")
    dataset = MsDroidDataset("../data/graphs.pkl").get()

    train_data, test_data = train_test_split(
        dataset, test_size=0.2, random_state=42
    )

    train_loader = DataLoader(train_data, batch_size=32, shuffle=True)
    test_loader = DataLoader(test_data, batch_size=32)

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print("[*] Using device:", device)

    model = MsDroidGNN().to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=0.001)
    criterion = torch.nn.CrossEntropyLoss()

    # Training loop
    for epoch in range(1, 6):   # 5 epochs
        model.train()
        total_loss = 0.0

        for batch in train_loader:
            batch = batch.to(device)

            optimizer.zero_grad()
            out = model(batch)
            loss = criterion(out, batch.y)
            loss.backward()
            optimizer.step()

            total_loss += loss.item()

        print(f"[Epoch {epoch}] Training Loss: {total_loss:.4f}")

    # Save trained model
    torch.save(model.state_dict(), "../models/msdroid_gnn.pth")
    print("[*] Model saved to models/msdroid_gnn.pth")


if __name__ == "__main__":
    train()

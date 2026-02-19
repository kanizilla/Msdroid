import pandas as pd

def load_datasets(drebin_path, benign_path):
    print("[*] Loading Drebin malware dataset...")
    drebin = pd.read_csv(drebin_path)
    drebin["label"] = 1   # Malware

    print("[*] Loading Benign dataset...")
    benign = pd.read_csv(benign_path)
    benign["label"] = 0   # Benign

    print("[*] Combining datasets...")
    data = pd.concat([drebin, benign], ignore_index=True)

    print("[*] Dataset shape:", data.shape)
    return data


if __name__ == "__main__":
    data = load_datasets(
        "../data/drebin.csv",
        "../data/benign.csv"
    )
    print(data.head())

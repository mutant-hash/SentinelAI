
from pathlib import Path
import pandas as pd
import numpy as np

project_folder = Path(__file__).resolve().parent

dataset_folder = (
    project_folder / "dataset" / "ml_dataset" / "MachineLearningCVE"
)

output_folder = project_folder / "dataset" / "processed"
output_folder.mkdir(parents=True, exist_ok=True)

dataset_files = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
]

BENIGN_LIMIT = 50000
ATTACK_LIMIT_PER_TYPE = 5000

benign_samples = []
attack_samples = []

benign_count = 0
attack_counts = {}

print("===== SENTINELAI SUPERVISED DATA PREPARATION =====")

for filename in dataset_files:

    file_path = dataset_folder / filename
    print(f"\nReading: {filename}")

    for chunk in pd.read_csv(file_path, chunksize=100000):

        chunk.columns = chunk.columns.str.strip()
        chunk["Label"] = chunk["Label"].astype(str).str.strip()

        # Collect BENIGN records only from Monday
        if filename.startswith("Monday") and benign_count < BENIGN_LIMIT:

            benign = chunk[chunk["Label"] == "BENIGN"]

            remaining = BENIGN_LIMIT - benign_count

            if not benign.empty:
                selected = benign.sample(
                    n=min(remaining, len(benign)),
                    random_state=42
                )

                benign_samples.append(selected)
                benign_count += len(selected)

        # Collect attack records from every non-Friday attack dataset
        attacks = chunk[chunk["Label"] != "BENIGN"]

        for attack_type, group in attacks.groupby("Label"):

            current_count = attack_counts.get(attack_type, 0)

            if current_count >= ATTACK_LIMIT_PER_TYPE:
                continue

            remaining = ATTACK_LIMIT_PER_TYPE - current_count

            selected = group.sample(
                n=min(remaining, len(group)),
                random_state=42
            )

            attack_samples.append(selected)
            attack_counts[attack_type] = current_count + len(selected)

    print("BENIGN collected:", benign_count)
    print("Attack categories collected:", len(attack_counts))

# Combine samples
benign_data = pd.concat(benign_samples, ignore_index=True)
attack_data = pd.concat(attack_samples, ignore_index=True)

# Preserve the original attack category
benign_data["AttackType"] = "BENIGN"
attack_data["AttackType"] = attack_data["Label"]

# Create binary classification targets
benign_data["Target"] = 0
attack_data["Target"] = 1

# Combine both classes
training_data = pd.concat(
    [benign_data, attack_data],
    ignore_index=True
)

# Remove the original Label column
training_data = training_data.drop(columns=["Label"])

# Convert network features to numeric values
feature_columns = [
    column for column in training_data.columns
    if column not in ["Target", "AttackType"]
]

training_data[feature_columns] = training_data[feature_columns].apply(
    pd.to_numeric,
    errors="coerce"
)

training_data[feature_columns] = training_data[feature_columns].replace(
    [np.inf, -np.inf],
    np.nan
)

# Shuffle the records
training_data = training_data.sample(
    frac=1,
    random_state=42
).reset_index(drop=True)

# Save the dataset
output_file = output_folder / "supervised_training.csv"
training_data.to_csv(output_file, index=False)

print("\n===== DATASET PREPARATION COMPLETE =====")
print("Total records:", len(training_data))
print("BENIGN records:", int((training_data["Target"] == 0).sum()))
print("ATTACK records:", int((training_data["Target"] == 1).sum()))
print("Network features:", len(feature_columns))

print("\n===== ATTACK TYPE DISTRIBUTION =====")
print(training_data["AttackType"].value_counts())

print("\nSaved to:", output_file)


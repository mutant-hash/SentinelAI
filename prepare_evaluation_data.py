
from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split


# Locate project folders
project_folder = Path(__file__).resolve().parent

input_file = (
    project_folder
    / "dataset"
    / "ml_dataset"
    / "MachineLearningCVE"
    / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)

output_folder = project_folder / "dataset" / "processed"
output_folder.mkdir(parents=True, exist_ok=True)

validation_file = output_folder / "ddos_threshold_validation.csv"
test_file = output_folder / "ddos_final_test.csv"


print("\n===== SENTINELAI EVALUATION DATA PREPARATION =====")


# Load Friday DDoS dataset
print("\nLoading Friday DDoS dataset...")

data = pd.read_csv(input_file)

# Clean column names and labels
data.columns = data.columns.str.strip()
data["Label"] = data["Label"].astype(str).str.strip()


# Separate BENIGN and DDoS records
benign_data = data[data["Label"] == "BENIGN"]
ddos_data = data[data["Label"] == "DDoS"]

print("Available BENIGN records:", len(benign_data))
print("Available DDoS records:", len(ddos_data))


# Select an equal number of records from each class
sample_size = min(5000, len(benign_data), len(ddos_data))

benign_sample = benign_data.sample(
    n=sample_size,
    random_state=42
)

ddos_sample = ddos_data.sample(
    n=sample_size,
    random_state=42
)


# Combine and shuffle the selected records
evaluation_data = pd.concat(
    [benign_sample, ddos_sample],
    ignore_index=True
)

evaluation_data = evaluation_data.sample(
    frac=1,
    random_state=42
).reset_index(drop=True)


# Split into threshold validation and final testing
threshold_validation, final_test = train_test_split(
    evaluation_data,
    test_size=0.5,
    random_state=42,
    stratify=evaluation_data["Label"]
)


# Reset indexes
threshold_validation = threshold_validation.reset_index(drop=True)
final_test = final_test.reset_index(drop=True)


# Save both datasets
threshold_validation.to_csv(validation_file, index=False)
final_test.to_csv(test_file, index=False)


# Display results
print("\n===== DATASET SPLIT RESULTS =====")

print("\nThreshold validation:")
print("Total records:", len(threshold_validation))
print(threshold_validation["Label"].value_counts())

print("\nFinal test:")
print("Total records:", len(final_test))
print(final_test["Label"].value_counts())

print("\nSaved files:")
print(validation_file)
print(test_file)

print("\n===== PREPARATION COMPLETE =====")

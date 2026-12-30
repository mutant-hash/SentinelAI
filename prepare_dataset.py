
from pathlib import Path
import pandas as pd
import numpy as np

# Locate the project folder
project_folder = Path(__file__).resolve().parent

# Locate the Monday dataset
input_file = (
    project_folder
    / "dataset"
    / "ml_dataset"
    / "MachineLearningCVE"
    / "Monday-WorkingHours.pcap_ISCX.csv"
)

# Output location
output_folder = project_folder / "dataset" / "processed"
output_folder.mkdir(parents=True, exist_ok=True)

# Output files
training_file = output_folder / "benign_training.csv"
validation_file = output_folder / "benign_validation.csv"

print("\n===== SENTINELAI DATA PREPARATION =====")

sampled_chunks = []

# Read the dataset in manageable chunks
for chunk in pd.read_csv(input_file, chunksize=100_000):

    # Clean column names
    chunk.columns = chunk.columns.str.strip()

    # Keep only normal network traffic
    chunk["Label"] = chunk["Label"].astype(str).str.strip()

    benign_data = chunk[chunk["Label"] == "BENIGN"].copy()

    # Remove the label column
    features = benign_data.drop(columns=["Label"])

    # Convert features to numeric values
    features = features.apply(pd.to_numeric, errors="coerce")

    # Replace infinite values with missing values
    features = features.replace([np.inf, -np.inf], np.nan)

    # Keep a sample from this chunk
    if not features.empty:
        sampled = features.sample(
            n=min(20_000, len(features)),
            random_state=42
        )

        sampled_chunks.append(sampled)

# Combine sampled chunks
all_data = pd.concat(sampled_chunks, ignore_index=True)

# Select a maximum of 100,000 records
all_data = all_data.sample(
    n=min(100_000, len(all_data)),
    random_state=42
).reset_index(drop=True)

# Split data: 80% training, 20% validation
training_data = all_data.sample(
    frac=0.8,
    random_state=42
)

validation_data = all_data.drop(training_data.index)

# Reset indexes
training_data = training_data.reset_index(drop=True)
validation_data = validation_data.reset_index(drop=True)

# Save both datasets
training_data.to_csv(training_file, index=False)
validation_data.to_csv(validation_file, index=False)

# Display results
print("\nDatasets created successfully!")

print("\nTraining dataset:")
print("Records:", len(training_data))

print("\nValidation dataset:")
print("Records:", len(validation_data))

print("\nFeatures:", len(training_data.columns))

print("\nTraining missing values:")
print(training_data.isna().sum().sum())

print("\nValidation missing values:")
print(validation_data.isna().sum().sum())

print("\nSaved files:")
print(training_file)
print(validation_file)

print("\n===== PREPARATION COMPLETE =====")


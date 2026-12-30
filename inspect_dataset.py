
from pathlib import Path
import pandas as pd

# Locate the folder containing all 8 CSV files
project_folder = Path(__file__).resolve().parent

data_folder = (
    project_folder
    / "dataset"
    / "ml_dataset"
    / "MachineLearningCVE"
)

print("\n===== SENTINELAI COMPLETE DATASET ANALYSIS =====")

# Find all CSV files
csv_files = sorted(data_folder.glob("*.csv"))

if not csv_files:
    print("ERROR: No CSV files found!")
    raise SystemExit

# Inspect each CSV file
for file_path in csv_files:

    total_rows = 0
    label_counts = {}
    missing_values = {}

    print(f"\n\nFILE: {file_path.name}")

    # Read in chunks to reduce memory usage
    for chunk in pd.read_csv(file_path, chunksize=100_000):

        # Clean column names
        chunk.columns = chunk.columns.str.strip()

        # Count records
        total_rows += len(chunk)

        # Count traffic labels
        chunk["Label"] = chunk["Label"].astype(str).str.strip()

        counts = chunk["Label"].value_counts()

        for label, count in counts.items():
            label_counts[label] = (
                label_counts.get(label, 0) + count
            )

        # Count missing values
        missing = chunk.isna().sum()

        for column, count in missing.items():
            missing_values[column] = (
                missing_values.get(column, 0) + count
            )

    # Display results
    print("Total records:", total_rows)

    print("\nTraffic labels:")

    for label, count in label_counts.items():
        print(f"  {label}: {count}")

    print("\nMissing values:")

    found_missing = False

    for column, count in missing_values.items():
        if count > 0:
            print(f"  {column}: {count}")
            found_missing = True

    if not found_missing:
        print("  None")

    print("-" * 60)

print("\n===== COMPLETE ANALYSIS FINISHED =====")



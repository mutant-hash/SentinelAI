
from pathlib import Path
import pandas as pd


# Locate calibration results
project_folder = Path(__file__).resolve().parent

results_file = (
    project_folder
    / "dataset"
    / "processed"
    / "threshold_results.csv"
)

# Load threshold results
results = pd.read_csv(results_file)

# Test different false-positive limits
fpr_limits = [0.05, 0.10, 0.20, 0.30, 0.40, 0.50]

print("\n===== SENTINELAI THRESHOLD TRADE-OFF =====")

for limit in fpr_limits:

    acceptable = results[
        results["false_positive_rate"] <= limit
    ]

    if acceptable.empty:
        print(f"\nFPR limit: {limit * 100:.0f}%")
        print("No suitable threshold found.")
        continue

    best = acceptable.loc[
        acceptable["recall"].idxmax()
    ]

    print(f"\nFPR limit: {limit * 100:.0f}%")
    print("Threshold:", round(best["threshold"], 6))
    print("Precision:", round(best["precision"] * 100, 2), "%")
    print("Recall:", round(best["recall"] * 100, 2), "%")
    print("F1-score:", round(best["f1_score"], 4))


print("\n===== ANALYSIS COMPLETE =====")

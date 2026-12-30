
from pathlib import Path
import pandas as pd

from detection.ml_detector import MLDetector

project_folder = Path(__file__).resolve().parent

test_file = (
    project_folder
    / "dataset"
    / "processed"
    / "ddos_final_test.csv"
)

data = pd.read_csv(test_file).head(10)

actual_labels = data["Label"].apply(
    lambda label: "BENIGN" if label == "BENIGN" else "ATTACK"
)

network_data = data.drop(columns=["Label"])

print("Loading SentinelAI ML detector...")
detector = MLDetector()

print("\nAnalyzing network traffic...")
results = detector.analyze(network_data)

correct = 0

print("\n===== SENTINELAI ML VALIDATION =====")

for index, result in enumerate(results):

    actual = actual_labels.iloc[index]
    predicted = result["prediction"]

    is_correct = actual == predicted

    if is_correct:
        correct += 1

    print(f"\nRecord: {index}")
    print(f"Actual: {actual}")
    print(f"Predicted: {predicted}")
    print(f"Attack Probability: {result['attack_probability']}")
    print(f"Result: {'CORRECT' if is_correct else 'INCORRECT'}")

accuracy = (correct / len(results)) * 100

print("\n===== VALIDATION SUMMARY =====")
print(f"Correct Predictions: {correct}/{len(results)}")
print(f"Accuracy: {accuracy:.2f}%")
print("\n===== VALIDATION COMPLETE =====")
